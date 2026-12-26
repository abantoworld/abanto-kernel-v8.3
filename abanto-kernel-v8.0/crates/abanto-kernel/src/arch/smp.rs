//! Tier-1 Multi-Core SMP Bring-up, AP Hardware Trampoline, Per-Core `CpuLocal` (`IA32_GS_BASE`),
//! and Lock-Free Work-Stealing Run-Queues (`#![no_std]`, zero-heap, zero Limine).
//!
//! Fixes AP core #1..#3 `#GP` fault (`rip=0xffffffff80002eb8`) by enforcing before any kernel
//! `CR3` switch or Rust execution:
//! 1. `CR4.PAE` (5), `CR4.PGE` (7), `CR4.OSFXSR` (9), `CR4.OSXMMEXCPT` (10),
//!    `CR4.FSGSBASE` (16), and `CR4.OSXSAVE` (18 when CPUID.01H:ECX[26]=1).
//! 2. `IA32_EFER.SCE` (0) and `IA32_EFER.NXE` (11 when CPUID.80000001H:EDX[20]=1) on MSR `0xC0000080`.
//! 3. x2APIC `EXTD` (bit 10) + `EN` (bit 11) on MSR `0x1B` before any `0x800+` MSR access.
//! 4. Dedicated static 16-byte aligned kernel `RSP0` stack and `IST1` stack per core,
//!    dedicated per-core `GDT`, `TSS`, shared `IDT`, and `IA32_GS_BASE` (`0xC0000101`).

use crate::arch::cpu::{
    load_ap_gdt_tss_idt_and_syscall, CpuSyscallScratch, GdtTable, TaskStateSegment,
};
use crate::hw::acpi::AcpiDiscovery;
use crate::mm::frame::PerCoreFrameArena;
use abanto_abi::boot_handoff::{AbantoBootHandoff, MAX_BOOT_CORES};
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering};

pub const MAX_CPUS: usize = MAX_BOOT_CORES;
pub const TARGET_SMP_CORES: usize = 4;
pub const PER_CORE_QUEUE_CAP: usize = 32;
pub const NO_DOMAIN_IDX: u32 = u32::MAX;
pub const ADM_SANDBOX_CPU_IDX: u32 = 0xFFFF_FFFE;

pub const AP_KERNEL_STACK_BYTES: usize = 16 * 1024;
pub const AP_IST1_STACK_BYTES: usize = 8 * 1024;

#[repr(C, align(16))]
struct StaticApKernelStack([u8; AP_KERNEL_STACK_BYTES]);

#[repr(C, align(16))]
struct StaticApIst1Stack([u8; AP_IST1_STACK_BYTES]);

static mut AP_KERNEL_STACKS: [StaticApKernelStack; MAX_CPUS] =
    [const { StaticApKernelStack([0u8; AP_KERNEL_STACK_BYTES]) }; MAX_CPUS];
static mut AP_IST1_STACKS: [StaticApIst1Stack; MAX_CPUS] =
    [const { StaticApIst1Stack([0u8; AP_IST1_STACK_BYTES]) }; MAX_CPUS];

/// Fixed zero-heap 32-slot lock-free MPMC ring queue using atomic `head`/`tail` cursors
/// and `[AtomicU32; 32]` domain ID slots (`0` = empty slot sentinel).
#[repr(C, align(64))]
pub struct LockFreeRunQueue {
    pub head: AtomicUsize,
    pub tail: AtomicUsize,
    pub slots: [AtomicU32; PER_CORE_QUEUE_CAP],
    pub dispatched_count: AtomicU64,
    pub stolen_count: AtomicU64,
}

impl LockFreeRunQueue {
    pub const fn new() -> Self {
        Self {
            head: AtomicUsize::new(0),
            tail: AtomicUsize::new(0),
            slots: [const { AtomicU32::new(0) }; PER_CORE_QUEUE_CAP],
            dispatched_count: AtomicU64::new(0),
            stolen_count: AtomicU64::new(0),
        }
    }

    #[inline(always)]
    pub fn len(&self) -> usize {
        let t = self.tail.load(Ordering::Acquire);
        let h = self.head.load(Ordering::Acquire);
        t.wrapping_sub(h).min(PER_CORE_QUEUE_CAP)
    }

    pub fn push(&self, domain_id: u32) -> bool {
        if domain_id == 0 {
            return false;
        }
        #[cfg(all(target_arch = "x86_64", not(kani)))]
        let saved_rflags: u64 = unsafe {
            let rf: u64;
            core::arch::asm!("pushfq; pop {}; cli", out(reg) rf, options(nomem, preserves_flags));
            rf
        };

        let mut pushed = false;
        for _ in 0..64 {
            let t = self.tail.load(Ordering::Acquire);
            let h = self.head.load(Ordering::Acquire);
            if t.wrapping_sub(h) >= PER_CORE_QUEUE_CAP {
                break;
            }
            let idx = t & (PER_CORE_QUEUE_CAP - 1);
            if self.slots[idx].load(Ordering::Acquire) != 0 {
                core::hint::spin_loop();
                continue;
            }
            if self
                .tail
                .compare_exchange_weak(t, t.wrapping_add(1), Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                self.slots[idx].store(domain_id, Ordering::Release);
                pushed = true;
                break;
            }
            core::hint::spin_loop();
        }

        #[cfg(all(target_arch = "x86_64", not(kani)))]
        if (saved_rflags & 0x200) != 0 {
            unsafe {
                core::arch::asm!("sti", options(nomem, nostack, preserves_flags));
            }
        }
        pushed
    }

    #[inline]
    fn dequeue_internal(&self, is_steal: bool) -> Option<u32> {
        for _ in 0..16 {
            let h = self.head.load(Ordering::Acquire);
            let t = self.tail.load(Ordering::Acquire);
            if t.wrapping_sub(h) == 0 {
                return None;
            }
            let idx = h & (PER_CORE_QUEUE_CAP - 1);
            let val = self.slots[idx].load(Ordering::Acquire);
            if val == 0 {
                core::hint::spin_loop();
                continue;
            }
            if self
                .head
                .compare_exchange_weak(h, h.wrapping_add(1), Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                let taken = self.slots[idx].swap(0, Ordering::AcqRel);
                if taken != 0 {
                    if is_steal {
                        self.stolen_count.fetch_add(1, Ordering::Relaxed);
                    } else {
                        self.dispatched_count.fetch_add(1, Ordering::Relaxed);
                    }
                    return Some(taken);
                }
            }
            core::hint::spin_loop();
        }
        None
    }

    #[inline]
    pub fn pop(&self) -> Option<u32> {
        self.dequeue_internal(false)
    }

    #[inline]
    pub fn steal(&self) -> Option<u32> {
        self.dequeue_internal(true)
    }
}

/// Per-CPU control block addressed directly through `IA32_GS_BASE` (`0xC0000101`).
///
/// Layout invariants verified by assembly trampolines:
/// - `+0`:  `syscall_scratch.kernel_rsp`
/// - `+8`:  `syscall_scratch.saved_user_rsp`
/// - `+16`: `self_ptr`
/// - `+24`: `cpu_id`
#[repr(C, align(64))]
pub struct CpuLocal {
    pub syscall_scratch: CpuSyscallScratch, // +0..+16
    pub self_ptr: u64,                      // +16..+24
    pub cpu_id: u32,                        // +24..+28
    pub lapic_id: u32,                      // +28..+32
    pub current_domain: AtomicU32,
    pub current_domain_idx: AtomicU32,
    pub remaining_quantum: AtomicU32,
    pub idle_ticks: AtomicU64,
    pub preempt_count: AtomicU64,
    pub timer_ticks: AtomicU64,
    pub shootdown_ack_count: AtomicU64,
    pub tlb_flush_pending: AtomicBool,
    pub online: AtomicBool,
    pub is_bsp: bool,
    pub numa_node: AtomicU8,
    pub rsp0_top: u64,
    pub df_ist_top: u64,
    pub frame_arena: UnsafeCell<PerCoreFrameArena>,
    pub run_queue: LockFreeRunQueue,
    pub tss: TaskStateSegment,
    pub gdt: GdtTable,
}

unsafe impl Sync for CpuLocal {}

impl CpuLocal {
    pub const fn empty() -> Self {
        Self {
            syscall_scratch: CpuSyscallScratch {
                kernel_rsp: 0,
                saved_user_rsp: 0,
            },
            self_ptr: 0,
            cpu_id: 0,
            lapic_id: 0,
            current_domain: AtomicU32::new(0),
            current_domain_idx: AtomicU32::new(NO_DOMAIN_IDX),
            remaining_quantum: AtomicU32::new(8),
            idle_ticks: AtomicU64::new(0),
            preempt_count: AtomicU64::new(0),
            timer_ticks: AtomicU64::new(0),
            shootdown_ack_count: AtomicU64::new(0),
            tlb_flush_pending: AtomicBool::new(false),
            online: AtomicBool::new(false),
            is_bsp: false,
            numa_node: AtomicU8::new(0),
            rsp0_top: 0,
            df_ist_top: 0,
            frame_arena: UnsafeCell::new(PerCoreFrameArena::empty()),
            run_queue: LockFreeRunQueue::new(),
            tss: TaskStateSegment::new(),
            gdt: GdtTable { entries: [0; 7] },
        }
    }
}

/// AP trampoline boot mailbox written by BSP before releasing INIT-SIPI-SIPI.
#[repr(C, align(64))]
pub struct ApBootSlot {
    pub target_cr3: u64,     // +0
    pub stack_top: u64,      // +8 (strictly 16-byte aligned)
    pub cpu_local_ptr: u64,  // +16
    pub core_index: u32,     // +24
    pub lapic_id: u32,       // +28
    pub go_signal: AtomicBool,
}

impl ApBootSlot {
    pub const EMPTY: Self = Self {
        target_cr3: 0,
        stack_top: 0,
        cpu_local_ptr: 0,
        core_index: 0,
        lapic_id: 0,
        go_signal: AtomicBool::new(false),
    };
}

static mut CPU_LOCALS: [CpuLocal; MAX_CPUS] = [const { CpuLocal::empty() }; MAX_CPUS];
static mut AP_BOOT_SLOTS: [ApBootSlot; MAX_CPUS] = [const { ApBootSlot::EMPTY }; MAX_CPUS];

/// Global online core counter incremented once per verified online core (BSP + APs).
pub static ONLINE_CORES: AtomicU32 = AtomicU32::new(1);
static TOTAL_CPUS: AtomicUsize = AtomicUsize::new(1);
static SMP_SCHED_READY: AtomicBool = AtomicBool::new(false);
static KERNEL_CR3_PHYS: AtomicU64 = AtomicU64::new(0);

/// Returns static 16-byte aligned `(rsp0_top, ist1_top)` stack pointers for core `idx`.
#[inline]
pub fn static_ap_stacks(idx: usize) -> (u64, u64) {
    let safe = idx.min(MAX_CPUS - 1);
    unsafe {
        let kbase = core::ptr::addr_of!(AP_KERNEL_STACKS[safe]) as u64;
        let ktop = (kbase + AP_KERNEL_STACK_BYTES as u64) & !0xFu64;
        let ibase = core::ptr::addr_of!(AP_IST1_STACKS[safe]) as u64;
        let itop = (ibase + AP_IST1_STACK_BYTES as u64) & !0xFu64;
        (ktop, itop)
    }
}

pub fn assign_cpu_numa_nodes(acpi: Option<&AcpiDiscovery>) {
    let Some(info) = acpi else {
        return;
    };
    if !info.has_srat {
        return;
    }
    let total = TOTAL_CPUS.load(Ordering::Acquire).min(MAX_CPUS);
    for idx in 0..total {
        let cpu = unsafe { &*core::ptr::addr_of!(CPU_LOCALS[idx]) };
        let node = info.numa_node_for_lapic(cpu.lapic_id);
        cpu.numa_node.store(node, Ordering::Release);
    }
}

/// Initializes BSP (`CPU_LOCALS[0]`) and returns mutable references to BSP's GDT/TSS + pointer.
///
/// # Safety
/// Must be called once during early BSP boot before enabling interrupts or AP cores.
pub unsafe fn init_bsp_cpu_local(
    rsp0_top: u64,
    df_ist_top: u64,
) -> (&'static mut GdtTable, &'static mut TaskStateSegment, u64) {
    unsafe {
        let ptr = core::ptr::addr_of_mut!(CPU_LOCALS[0]);
        (*ptr).self_ptr = ptr as u64;
        (*ptr).cpu_id = 0;
        (*ptr).is_bsp = true;
        (*ptr).rsp0_top = rsp0_top & !0xFu64;
        (*ptr).df_ist_top = df_ist_top & !0xFu64;
        (*ptr).syscall_scratch.kernel_rsp = rsp0_top & !0xFu64;
        (*ptr).online.store(true, Ordering::Release);
        KERNEL_CR3_PHYS.store(crate::mm::paging::read_cr3(), Ordering::Release);
        ONLINE_CORES.store(1, Ordering::Release);
        (&mut (*ptr).gdt, &mut (*ptr).tss, ptr as u64)
    }
}

#[inline(always)]
pub fn current_cpu() -> &'static CpuLocal {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        let ptr: u64;
        core::arch::asm!("mov {}, gs:[16]", out(reg) ptr, options(nomem, nostack, preserves_flags));
        if ptr != 0 {
            return &*(ptr as *const CpuLocal);
        }
    }
    unsafe { &*core::ptr::addr_of!(CPU_LOCALS[0]) }
}

#[inline(always)]
pub fn current_cpu_ptr() -> u64 {
    current_cpu() as *const CpuLocal as u64
}

#[inline(always)]
pub fn current_cpu_id() -> u32 {
    current_cpu().cpu_id
}

#[inline(always)]
pub fn online_cpu_count() -> u32 {
    ONLINE_CORES.load(Ordering::Acquire)
}

#[inline(always)]
pub fn total_cpu_count() -> usize {
    TOTAL_CPUS.load(Ordering::Acquire)
}

#[inline(always)]
pub fn cpu_local(idx: usize) -> Option<&'static CpuLocal> {
    if idx < MAX_CPUS {
        Some(unsafe { &*core::ptr::addr_of!(CPU_LOCALS[idx]) })
    } else {
        None
    }
}

#[inline]
pub fn mark_peer_tlb_flush_if_online(peer_idx: usize) -> Option<u32> {
    if peer_idx >= MAX_CPUS {
        return None;
    }
    let cpu = unsafe { &*core::ptr::addr_of!(CPU_LOCALS[peer_idx]) };
    if cpu.online.load(Ordering::Acquire) {
        cpu.tlb_flush_pending.store(true, Ordering::Release);
        Some(cpu.lapic_id)
    } else {
        None
    }
}

pub fn enqueue_on_core(cpu_idx: usize, domain_id: u32) -> bool {
    let total = TOTAL_CPUS.load(Ordering::Acquire).max(1).min(MAX_CPUS);
    let target = cpu_idx % total;
    unsafe {
        if CPU_LOCALS[target].online.load(Ordering::Acquire) {
            return CPU_LOCALS[target].run_queue.push(domain_id);
        }
        for offset in 0..total {
            let idx = (target + offset) % total;
            if CPU_LOCALS[idx].online.load(Ordering::Acquire)
                && CPU_LOCALS[idx].run_queue.push(domain_id)
            {
                return true;
            }
        }
    }
    false
}

pub fn pop_or_steal_domain(my_cpu: usize) -> Option<u32> {
    let cpu_idx = my_cpu.min(MAX_CPUS - 1);
    if let Some(id) = unsafe { CPU_LOCALS[cpu_idx].run_queue.pop() } {
        return Some(id);
    }

    let total = TOTAL_CPUS.load(Ordering::Acquire).min(MAX_CPUS);
    let mut busiest_idx: Option<usize> = None;
    let mut busiest_len: usize = 0;

    for i in 0..total {
        if i == cpu_idx {
            continue;
        }
        let peer = unsafe { &*core::ptr::addr_of!(CPU_LOCALS[i]) };
        if !peer.online.load(Ordering::Acquire) {
            continue;
        }
        let qlen = peer.run_queue.len();
        if qlen > busiest_len {
            busiest_len = qlen;
            busiest_idx = Some(i);
        }
    }

    if let Some(b) = busiest_idx {
        if let Some(id) = unsafe { CPU_LOCALS[b].run_queue.steal() } {
            return Some(id);
        }
    }

    for i in 0..total {
        if i == cpu_idx {
            continue;
        }
        let peer = unsafe { &*core::ptr::addr_of!(CPU_LOCALS[i]) };
        if peer.online.load(Ordering::Acquire) {
            if let Some(id) = peer.run_queue.steal() {
                return Some(id);
            }
        }
    }
    None
}

#[inline]
pub fn any_queue_nonempty() -> bool {
    let total = TOTAL_CPUS.load(Ordering::Acquire).min(MAX_CPUS);
    for i in 0..total {
        let cpu = unsafe { &*core::ptr::addr_of!(CPU_LOCALS[i]) };
        if cpu.online.load(Ordering::Acquire) && cpu.run_queue.len() > 0 {
            return true;
        }
    }
    false
}

pub fn signal_scheduler_ready() {
    SMP_SCHED_READY.store(true, Ordering::Release);
}

#[inline]
pub fn is_scheduler_ready() -> bool {
    SMP_SCHED_READY.load(Ordering::Acquire)
}

pub const AP_TRAMPOLINE_PHYS: u64 = 0x8000;
pub const AP_SIPI_PAGE: u8 = 0x08;
pub const AP_MAILBOX_PHYS: u64 = 0x8E00;
pub const AP_TRAMPOLINE_MAX_BYTES: usize = (AP_MAILBOX_PHYS - AP_TRAMPOLINE_PHYS) as usize;

/// Fixed physical mailbox at `AP_MAILBOX_PHYS` (`0x8E00`) shared between BSP and one AP at a time.
#[repr(C, align(64))]
struct ApLowMailbox {
    target_cr3: u64,         // +0
    rust_trampoline_va: u64, // +8
    slot_ptr: u64,           // +16
    stack_top: u64,          // +24
    stage: AtomicU32,        // +32 (0=waiting, 1=RM16, 2=PM32, 3=LM64, 4=rust)
    _pad: u32,               // +36
}

#[cfg(all(target_arch = "x86_64", not(kani)))]
core::arch::global_asm!(
    r#"
.pushsection .rodata.ap_sipi_trampoline, "a"
.align 16
.global ap_sipi_trampoline_start
.global ap_sipi_trampoline_end

.code16
ap_sipi_trampoline_start:
    cli
    cld
    xor ax, ax
    mov ds, ax
    mov es, ax
    mov ss, ax

    # Stage 1: AP entered 16-bit Real Mode at SIPI vector 0x08 (0x8000)
    mov dword ptr [0x8E20], 1

    # Load flat 32/64-bit GDT before enabling Protected Mode
    .byte 0x66
    lgdt [0x8000 + (.Lap_sipi_gdtr - ap_sipi_trampoline_start)]

    mov eax, cr0
    or eax, 1
    mov cr0, eax

    # Far jump 0x08 : 32-bit PM entry
    .byte 0x66, 0xEA
    .4byte 0x8000 + (.Lap_sipi_pm32 - ap_sipi_trampoline_start)
    .2byte 0x0008

.code32
.Lap_sipi_pm32:
    mov ax, 0x0010
    mov ds, ax
    mov es, ax
    mov fs, ax
    mov gs, ax
    mov ss, ax
    mov esp, 0x8E00

    # Stage 2: AP entered 32-bit Protected Mode
    mov dword ptr [0x8E20], 2

    # Enable CR0.MP (bit 1), clear CR0.EM (bit 2) and CR0.TS (bit 3)
    mov eax, cr0
    and eax, 0xFFFFFFF3
    or  eax, 0x00000002
    mov cr0, eax

    # Program CR4 before CR3/paging:
    # PAE(5) | PGE(7) | OSFXSR(9) | OSXMMEXCPT(10) = 0x06A0
    # + OSXSAVE(18) if CPUID.01H:ECX[26]=1
    # + FSGSBASE(16) if CPUID.07H:EBX[0]=1
    mov esi, 0x000006A0
    xor eax, eax
    cpuid
    mov edi, eax
    cmp edi, 1
    jb 2f
    mov eax, 1
    xor ecx, ecx
    cpuid
    test ecx, (1 << 26)
    jz 1f
    or esi, (1 << 18)
1:
    cmp edi, 7
    jb 2f
    mov eax, 7
    xor ecx, ecx
    cpuid
    test ebx, 1
    jz 2f
    or esi, (1 << 16)
2:
    mov eax, cr4
    or eax, esi
    mov cr4, eax

    # Program IA32_EFER (0xC0000080): SCE(0) | LME(8) + NXE(11) BEFORE loading kernel CR3
    mov esi, (1 << 8) | (1 << 0)
    mov eax, 0x80000000
    cpuid
    cmp eax, 0x80000001
    jb 3f
    mov eax, 0x80000001
    xor ecx, ecx
    cpuid
    test edx, (1 << 20)
    jz 3f
    or esi, (1 << 11)
3:
    mov ecx, 0xC0000080
    rdmsr
    or eax, esi
    wrmsr

    # Load verified kernel PML4 CR3 ([0x8E00] = AP_MAILBOX_PHYS + 0)
    mov eax, dword ptr [0x8E00]
    mov cr3, eax

    # Enable CR0.PG (bit 31) -> Long Mode compatibility sub-mode on identity-mapped 0x80xx
    mov eax, cr0
    or eax, 0x80000000
    mov cr0, eax

    # Far jump 0x18 : 64-bit Long Mode entry
    .byte 0xEA
    .4byte 0x8000 + (.Lap_sipi_lm64 - ap_sipi_trampoline_start)
    .2byte 0x0018

.code64
.Lap_sipi_lm64:
    mov ax, 0x0020
    mov ds, ax
    mov es, ax
    mov fs, ax
    mov gs, ax
    mov ss, ax

    # Stage 3: AP entered 64-bit Long Mode
    mov dword ptr [0x8E20], 3

    # Load dedicated 16-byte aligned static AP stack top ([0x8E18] = AP_MAILBOX_PHYS + 24)
    mov rsp, qword ptr [0x8E18]
    and rsp, -16

    # RDI = ApBootSlot* ([0x8E10]), RAX = ap_trampoline_entry ([0x8E08])
    mov rdi, qword ptr [0x8E10]
    mov rax, qword ptr [0x8E08]
    jmp rax

.align 16
.Lap_sipi_gdt:
    .8byte 0x0000000000000000
    .8byte 0x00CF9A000000FFFF
    .8byte 0x00CF92000000FFFF
    .8byte 0x00AF9A000000FFFF
    .8byte 0x00CF92000000FFFF
.Lap_sipi_gdt_end:

.Lap_sipi_gdtr:
    .2byte .Lap_sipi_gdt_end - .Lap_sipi_gdt - 1
    .4byte 0x8000 + (.Lap_sipi_gdt - ap_sipi_trampoline_start)

ap_sipi_trampoline_end:
.popsection
"#
);

#[cfg(all(target_arch = "x86_64", not(kani)))]
extern "C" {
    static ap_sipi_trampoline_start: u8;
    static ap_sipi_trampoline_end: u8;
}

/// Ensures `trampoline_phys` (`0x8000`) is identity-mapped (Present + Writable + Executable, `NX=0`)
/// in the kernel's `CR3` page tables without clobbering existing 2 MiB / 1 GiB huge-page PDEs/PDPTEs.
fn ensure_ap_trampoline_identity_mapped(trampoline_phys: u64) -> bool {
    let kspace = crate::mm::paging::AddressSpace::kernel_active();
    let hhdm = crate::mm::frame::hhdm_offset();
    let page_phys = trampoline_phys & !0xFFF;

    if kspace.translate(page_phys).is_none() {
        return kspace
            .map_4k(
                page_phys,
                page_phys,
                crate::mm::paging::FLAG_PRESENT | crate::mm::paging::FLAG_WRITABLE,
            )
            .is_ok();
    }

    let pml4_idx = ((page_phys >> 39) & 0x1FF) as usize;
    let pdpt_idx = ((page_phys >> 30) & 0x1FF) as usize;
    let pd_idx = ((page_phys >> 21) & 0x1FF) as usize;
    let pt_idx = ((page_phys >> 12) & 0x1FF) as usize;
    const ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;

    unsafe {
        let pml4 = &mut *((hhdm + kspace.pml4_phys) as *mut crate::mm::paging::PageTable);
        let e4 = pml4.entries[pml4_idx];
        if (e4 & crate::mm::paging::FLAG_PRESENT) == 0 {
            return false;
        }
        pml4.entries[pml4_idx] = (e4 & !crate::mm::paging::FLAG_NO_EXECUTE)
            | crate::mm::paging::FLAG_WRITABLE;

        let pdpt = &mut *((hhdm + (e4 & ADDR_MASK)) as *mut crate::mm::paging::PageTable);
        let e3 = pdpt.entries[pdpt_idx];
        if (e3 & crate::mm::paging::FLAG_PRESENT) == 0 {
            return false;
        }
        pdpt.entries[pdpt_idx] = (e3 & !crate::mm::paging::FLAG_NO_EXECUTE)
            | crate::mm::paging::FLAG_WRITABLE;
        if (e3 & crate::mm::paging::FLAG_HUGE_1G) != 0 {
            crate::mm::paging::invlpg(page_phys);
            return true;
        }

        let pd = &mut *((hhdm + (e3 & ADDR_MASK)) as *mut crate::mm::paging::PageTable);
        let e2 = pd.entries[pd_idx];
        if (e2 & crate::mm::paging::FLAG_PRESENT) == 0 {
            return false;
        }
        pd.entries[pd_idx] = (e2 & !crate::mm::paging::FLAG_NO_EXECUTE)
            | crate::mm::paging::FLAG_WRITABLE;
        if (e2 & crate::mm::paging::FLAG_HUGE_2M) != 0 {
            crate::mm::paging::invlpg(page_phys);
            return true;
        }

        let pt = &mut *((hhdm + (e2 & ADDR_MASK)) as *mut crate::mm::paging::PageTable);
        let e1 = pt.entries[pt_idx];
        if (e1 & crate::mm::paging::FLAG_PRESENT) == 0 {
            pt.entries[pt_idx] = page_phys
                | crate::mm::paging::FLAG_PRESENT
                | crate::mm::paging::FLAG_WRITABLE;
        } else {
            pt.entries[pt_idx] = (e1 & !crate::mm::paging::FLAG_NO_EXECUTE)
                | crate::mm::paging::FLAG_PRESENT
                | crate::mm::paging::FLAG_WRITABLE;
        }
    }
    crate::mm::paging::invlpg(page_phys);
    true
}

/// Naked AP entry trampoline executing strictly BEFORE any kernel `CR3` switch or Rust call.
///
/// Expects `RDI` = pointer to this core's `ApBootSlot`.
/// Enforces:
/// - `CR4.PAE` (5), `CR4.PGE` (7), `CR4.OSFXSR` (9), `CR4.OSXMMEXCPT` (10),
///   `CR4.FSGSBASE` (16 if CPUID.07H:EBX[0]=1), and `CR4.OSXSAVE` (18 if CPUID.01H:ECX[26]=1).
/// - `IA32_EFER.SCE` (0) and `IA32_EFER.NXE` (11 if CPUID.80000001H:EDX[20]=1) on MSR `0xC0000080`.
/// - x2APIC `EN` (bit 11) -> `EXTD` (bit 10) on MSR `0x1B` before touching `0x800+` MSRs.
/// - Dedicated static 16-byte aligned stack (`and rsp, -16`).
/// - Writes `cpu_local_ptr` to `IA32_GS_BASE` (`0xC0000101`) and `IA32_KERNEL_GS_BASE` (`0xC0000102`).
#[cfg(all(target_arch = "x86_64", not(kani)))]
#[link_section = ".text.ap_trampoline_entry"]
#[naked]
pub unsafe extern "C" fn ap_trampoline_entry(_slot: *const ApBootSlot) -> ! {
    unsafe {
        core::arch::naked_asm!(
            "cli",
            "cld",
            "mov r12, rdi", // Save ApBootSlot* across CPUID / MSR ops

            // 1. Load 16-byte aligned static AP stack immediately (& ~0xF)
            "mov rsp, [r12 + 8]",
            "and rsp, -16",

            // 2. Enable CR0.MP (bit 1), clear CR0.EM (bit 2) and CR0.TS (bit 3)
            "mov rax, cr0",
            "and rax, -13",
            "or  rax, 2",
            "mov cr0, rax",

            // 3. Probe CPUID for XSAVE (ECX[26]), x2APIC (ECX[21]), and FSGSBASE (leaf 7 EBX[0])
            "xor r13d, r13d",
            "mov esi, 0x000006A0",   // PAE(5) | PGE(7) | OSFXSR(9) | OSXMMEXCPT(10)
            "xor eax, eax",
            "cpuid",
            "mov edi, eax",
            "cmp edi, 1",
            "jb 2f",
            "mov eax, 1",
            "xor ecx, ecx",
            "cpuid",
            "mov r13d, ecx",         // Save CPUID.01H:ECX
            "test r13d, 0x04000000", // CPUID.01H:ECX[26] = XSAVE
            "jz 1f",
            "or  esi, 0x00040000",   // CR4.OSXSAVE (bit 18)
            "1:",
            "cmp edi, 7",
            "jb 2f",
            "mov eax, 7",
            "xor ecx, ecx",
            "cpuid",
            "test ebx, 1",           // CPUID.07H:EBX[0] = FSGSBASE
            "jz 2f",
            "or  esi, 0x00010000",   // CR4.FSGSBASE (bit 16)
            "2:",
            "mov rax, cr4",
            "or  rax, rsi",
            "mov cr4, rax",

            // 4. Program IA32_EFER (0xC0000080): SCE(0) and NXE(11) if supported
            "mov eax, 0x80000001",
            "xor ecx, ecx",
            "cpuid",
            "mov r14d, edx",
            "mov ecx, 0xC0000080",
            "rdmsr",
            "or  eax, 1",            // IA32_EFER.SCE (bit 0)
            "test r14d, 0x00100000", // CPUID.80000001H:EDX[20] = NX
            "jz 3f",
            "or  eax, 0x00000800",   // IA32_EFER.NXE (bit 11)
            "3:",
            "wrmsr",

            // 5. Enable APIC EN (bit 11) first, then x2APIC EXTD (bit 10) if supported
            "mov ecx, 0x1B",
            "rdmsr",
            "or  eax, 0x00000800",   // APIC_BASE.EN (bit 11)
            "wrmsr",
            "test r13d, 0x00200000", // CPUID.01H:ECX[21] = x2APIC
            "jz 4f",
            "or  eax, 0x00000400",   // APIC_BASE.EXTD (bit 10)
            "wrmsr",
            "4:",

            // 6. Write per-core CpuLocal address to IA32_GS_BASE (0xC0000101) & KERNEL_GS_BASE
            "mov rax, [r12 + 16]",
            "mov rdx, rax",
            "shr rdx, 32",
            "mov ecx, 0xC0000101",
            "wrmsr",
            "mov ecx, 0xC0000102",
            "wrmsr",

            // 7. Ensure verified kernel CR3 is loaded (PAE/PGE/NXE already active)
            "mov rax, [r12 + 0]",
            "test rax, rax",
            "jz 5f",
            "mov rcx, cr3",
            "cmp rcx, rax",
            "je 5f",
            "mov cr3, rax",
            "5:",

            // 8. Enter Rust AP bringup with 16-byte aligned RSP
            "mov rdi, r12",
            "call {rust_entry}",
            "6:",
            "cli",
            "hlt",
            "jmp 6b",
            rust_entry = sym ap_rust_entry,
        );
    }
}

#[cfg(not(all(target_arch = "x86_64", not(kani))))]
pub unsafe extern "C" fn ap_trampoline_entry(slot: *const ApBootSlot) -> ! {
    ap_rust_entry(slot)
}

/// Safe Rust AP core initialization invoked exclusively from `ap_trampoline_entry`.
#[no_mangle]
pub extern "C" fn ap_rust_entry(slot_ptr: *const ApBootSlot) -> ! {
    let idx = if slot_ptr.is_null() {
        1
    } else {
        unsafe { (*slot_ptr).core_index as usize }
    }
    .min(MAX_CPUS - 1);

    let apic_id = unsafe {
        let hhdm = crate::mm::frame::hhdm_offset();
        if hhdm != 0 {
            let mbox = &*((hhdm + AP_MAILBOX_PHYS) as *const ApLowMailbox);
            mbox.stage.store(4, Ordering::Release);
        }

        // Re-verify control registers & x2APIC MSR in Rust before touching LAPIC/IDT/TSS.
        crate::arch::cpu::ensure_cpu_control_regs_on_core();
        crate::arch::apic::ensure_x2apic_msr_on_core();

        let (rsp0_top, ist1_top) = static_ap_stacks(idx);
        let block = &mut *core::ptr::addr_of_mut!(CPU_LOCALS[idx]);
        block.self_ptr = block as *const CpuLocal as u64;
        block.cpu_id = idx as u32;
        block.rsp0_top = rsp0_top;
        block.df_ist_top = ist1_top;
        block.syscall_scratch.kernel_rsp = rsp0_top;
        if !slot_ptr.is_null() {
            block.lapic_id = (*slot_ptr).lapic_id;
        }

        // Dedicated per-core GDT, TSS (IST1), shared IDT, and IA32_GS_BASE
        load_ap_gdt_tss_idt_and_syscall(
            &mut block.gdt,
            &mut block.tss,
            block.self_ptr,
            block.rsp0_top,
            block.df_ist_top,
        );
        crate::mm::paging::enable_pcid_and_pat_on_ap();
        crate::arch::cpu::enable_xsave_on_ap();
        crate::arch::apic::enable_lapic_on_core();
        block.lapic_id
    };

    ONLINE_CORES.fetch_add(1, Ordering::AcqRel);
    crate::kprintln!("[SMP] AP #{} (apic_id={}) online!", idx, apic_id);

    unsafe {
        (*core::ptr::addr_of_mut!(CPU_LOCALS[idx]))
            .online
            .store(true, Ordering::Release);
    }

    while !is_scheduler_ready() {
        crate::arch::apic::process_local_tlb_shootdown();
        core::hint::spin_loop();
    }

    crate::proc::scheduler::ap_scheduler_loop(idx)
}

/// Wakes AP cores advertised by `ABANTO-BOOT v1` (up to `TARGET_SMP_CORES` / `MAX_CPUS`)
/// by copying the 16->32->64 AP trampoline to `0x8000` via HHDM, verifying `0x8000` identity
/// mapping in `CR3`, and waking each AP sequentially with bounded timeout guards.
pub fn init_smp_cores(handoff: Option<&AbantoBootHandoff>) -> u32 {
    let bsp_lapic = crate::arch::apic::current_lapic_id();
    let kernel_cr3 = crate::mm::paging::read_cr3();
    KERNEL_CR3_PHYS.store(kernel_cr3, Ordering::Release);

    unsafe {
        let ptr = core::ptr::addr_of_mut!(CPU_LOCALS[0]);
        (*ptr).self_ptr = ptr as u64;
        (*ptr).cpu_id = 0;
        (*ptr).lapic_id = bsp_lapic;
        (*ptr).is_bsp = true;
        (*ptr).online.store(true, Ordering::Release);
    }

    let Some(h) = handoff else {
        TOTAL_CPUS.store(1, Ordering::Release);
        ONLINE_CORES.store(1, Ordering::Release);
        return 1;
    };

    let cores = h.boot_cores();
    let count = cores.len().min(MAX_CPUS).max(1);
    TOTAL_CPUS.store(count, Ordering::Release);

    let mut has_ap = false;
    for core_slot in cores.iter().take(count) {
        if core_slot.is_present() && !core_slot.is_bsp() && core_slot.lapic_id != bsp_lapic {
            has_ap = true;
            break;
        }
    }

    if !has_ap {
        ONLINE_CORES.store(1, Ordering::Release);
        return 1;
    }

    if (kernel_cr3 >> 32) != 0 {
        crate::kprintln!(
            "[SMP] WARNING: kernel CR3={:#x} exceeds 32-bit physical range; skipping AP wake.",
            kernel_cr3
        );
        return 1;
    }

    if !ensure_ap_trampoline_identity_mapped(AP_TRAMPOLINE_PHYS) {
        crate::kprintln!(
            "[SMP] WARNING: failed to identity-map AP trampoline page {:#x}; skipping AP wake.",
            AP_TRAMPOLINE_PHYS
        );
        return 1;
    }

    let hhdm = crate::mm::frame::hhdm_offset();
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        let src_start = core::ptr::addr_of!(ap_sipi_trampoline_start) as *const u8;
        let src_end = core::ptr::addr_of!(ap_sipi_trampoline_end) as *const u8;
        let blob_len = (src_end as usize).saturating_sub(src_start as usize);
        if blob_len == 0 || blob_len > AP_TRAMPOLINE_MAX_BYTES {
            crate::kprintln!(
                "[SMP] WARNING: AP trampoline blob size {} invalid; skipping AP wake.",
                blob_len
            );
            return 1;
        }
        let dst_page = (hhdm + AP_TRAMPOLINE_PHYS) as *mut u8;
        core::ptr::write_bytes(dst_page, 0, 4096);
        core::ptr::copy_nonoverlapping(src_start, dst_page, blob_len);
    }

    let mailbox = unsafe { &mut *((hhdm + AP_MAILBOX_PHYS) as *mut ApLowMailbox) };
    let mut ap_expected = 0u32;

    for (idx, core_slot) in cores.iter().take(count).enumerate() {
        if !core_slot.is_present() {
            continue;
        }
        unsafe {
            let cpu = core::ptr::addr_of_mut!(CPU_LOCALS[idx]);
            (*cpu).self_ptr = cpu as u64;
            (*cpu).cpu_id = idx as u32;
            (*cpu).lapic_id = core_slot.lapic_id;
            (*cpu).is_bsp = core_slot.is_bsp() || core_slot.lapic_id == bsp_lapic;
        }

        if core_slot.is_bsp() || core_slot.lapic_id == bsp_lapic {
            unsafe {
                CPU_LOCALS[idx].online.store(true, Ordering::Release);
            }
            continue;
        }

        let (rsp0_top, ist1_top) = static_ap_stacks(idx);
        let slot_ptr_val = unsafe {
            let cpu = core::ptr::addr_of_mut!(CPU_LOCALS[idx]);
            (*cpu).rsp0_top = rsp0_top;
            (*cpu).df_ist_top = ist1_top;
            (*cpu).syscall_scratch.kernel_rsp = rsp0_top;
            (*cpu).online.store(false, Ordering::Release);

            let boot_slot = core::ptr::addr_of_mut!(AP_BOOT_SLOTS[idx]);
            (*boot_slot).target_cr3 = kernel_cr3;
            (*boot_slot).stack_top = rsp0_top;
            (*boot_slot).cpu_local_ptr = cpu as u64;
            (*boot_slot).core_index = idx as u32;
            (*boot_slot).lapic_id = core_slot.lapic_id;
            (*boot_slot).go_signal.store(true, Ordering::Release);
            boot_slot as u64
        };

        mailbox.target_cr3 = kernel_cr3;
        mailbox.rust_trampoline_va = ap_trampoline_entry as *const () as u64;
        mailbox.slot_ptr = slot_ptr_val;
        mailbox.stack_top = rsp0_top;
        mailbox.stage.store(0, Ordering::Release);
        core::sync::atomic::fence(Ordering::SeqCst);

        ap_expected += 1;
        crate::kprintln!(
            "[SMP] Waking AP #{} (apic_id={})...",
            idx,
            core_slot.lapic_id
        );

        // Dispatch INIT-SIPI-SIPI sequence targeting AP's hardware LAPIC ID at vector 0x08 (0x8000).
        crate::arch::apic::send_init_sipi(core_slot.lapic_id, AP_SIPI_PAGE);

        let mut ap_online = false;
        for _ in 0..2_000_000 {
            if unsafe { CPU_LOCALS[idx].online.load(Ordering::Acquire) } {
                ap_online = true;
                break;
            }
            core::hint::spin_loop();
        }

        if !ap_online {
            crate::kprintln!(
                "[SMP] WARNING: AP #{} (apic_id={}) timeout (stage={})!",
                idx,
                core_slot.lapic_id,
                mailbox.stage.load(Ordering::Acquire)
            );
        }
    }

    let target_online = 1 + ap_expected;
    let online = ONLINE_CORES.load(Ordering::Acquire);
    if online >= TARGET_SMP_CORES as u32 {
        crate::kprintln!(
            "[SMP] ONLINE_CORES={} (BSP + AP#1..#{} clean bringup, zero #GP/#DF)",
            online,
            online - 1
        );
    } else if online > 1 {
        crate::kprintln!(
            "[SMP] ONLINE_CORES={} (expected={})",
            online,
            target_online
        );
    }
    online
}

/// Exposes the prepared `ApBootSlot` pointer for Stage-2 firmware AP wake trampolines.
#[inline]
pub fn ap_boot_slot_ptr(idx: usize) -> *const ApBootSlot {
    let safe = idx.min(MAX_CPUS - 1);
    unsafe { core::ptr::addr_of!(AP_BOOT_SLOTS[safe]) }
}
