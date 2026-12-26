//! x86_64 GDT, 64-bit TSS, SYSCALL/SYSRET & Unified TrapFrame Context-Switch Trampolines

use core::mem::size_of;
use core::sync::atomic::{AtomicU64, Ordering};

pub const IRQ_BIT_TIMER: u64 = 1 << 0;
pub const IRQ_BIT_INPUT: u64 = 1 << 1;
pub const IRQ_BIT_IO: u64 = 1 << 2;
pub const IRQ_BIT_NET: u64 = 1 << 3;
pub const IRQ_BIT_SERIAL: u64 = 1 << 4;
pub const IRQ_BIT_DOORBELL: u64 = 1 << 5;

pub const IA32_GS_BASE: u32 = 0xC000_0101;
pub const IA32_KERNEL_GS_BASE: u32 = 0xC000_0102;

pub const CR4_PAE: u64 = 1 << 5;
pub const CR4_PGE: u64 = 1 << 7;
pub const CR4_OSFXSR: u64 = 1 << 9;
pub const CR4_OSXMMEXCPT: u64 = 1 << 10;
pub const CR4_FSGSBASE: u64 = 1 << 16;
pub const CR4_OSXSAVE: u64 = 1 << 18;
pub const XCR0_X87: u64 = 1 << 0;
pub const XCR0_SSE: u64 = 1 << 1;
pub const XCR0_AVX: u64 = 1 << 2;
pub const XSAVE_AREA_BYTES: usize = 2048;

/// Enforces mandatory x86_64 `CR4` and `IA32_EFER` architectural bits on the calling core
/// before switching `CR3` or running SIMD/GS-relative kernel code.
pub unsafe fn ensure_cpu_control_regs_on_core() {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        enable_sse_cr0_cr4();
        let max_std = core::arch::x86_64::__cpuid(0x0000_0000).eax;
        let leaf1 = core::arch::x86_64::__cpuid(0x0000_0001);
        let has_xsave = (leaf1.ecx & (1 << 26)) != 0;
        let has_fsgsbase = if max_std >= 7 {
            (core::arch::x86_64::__cpuid_count(0x0000_0007, 0).ebx & 1) != 0
        } else {
            false
        };

        let mut cr4: u64;
        core::arch::asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack));
        let mut required = CR4_PAE | CR4_PGE | CR4_OSFXSR | CR4_OSXMMEXCPT;
        if has_fsgsbase {
            required |= CR4_FSGSBASE;
        }
        if has_xsave {
            required |= CR4_OSXSAVE;
        }
        let next_cr4 = cr4 | required;
        if next_cr4 != cr4 {
            core::arch::asm!("mov cr4, {}", in(reg) next_cr4, options(nomem, nostack));
        }

        const IA32_EFER: u32 = 0xC000_0080;
        let ext_max = core::arch::x86_64::__cpuid(0x8000_0000).eax;
        let has_nx = if ext_max >= 0x8000_0001 {
            (core::arch::x86_64::__cpuid(0x8000_0001).edx & (1 << 20)) != 0
        } else {
            false
        };
        let mut efer = rdmsr(IA32_EFER) | 1; // SCE (bit 0)
        if has_nx {
            efer |= 1 << 11; // NXE (bit 11)
        }
        wrmsr(IA32_EFER, efer);
    }
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
#[repr(u8)]
pub enum XSaveMode {
    FxSave = 0,
    XSave = 1,
    XSaveOpt = 2,
}

#[derive(Copy, Clone, Debug)]
pub struct XSaveCaps {
    pub supported: bool,
    pub osxsave_active: bool,
    pub xsaveopt_active: bool,
    pub avx_active: bool,
    pub xcr0_mask: u64,
    pub save_size: u32,
    pub mode: XSaveMode,
}

impl XSaveCaps {
    pub const FALLBACK: Self = Self {
        supported: false,
        osxsave_active: false,
        xsaveopt_active: false,
        avx_active: false,
        xcr0_mask: XCR0_X87 | XCR0_SSE,
        save_size: 512,
        mode: XSaveMode::FxSave,
    };
}

/// 64-byte aligned fixed zero-heap x87/SSE/AVX vector save area stored per Ring-3 domain.
#[repr(C, align(64))]
#[derive(Copy, Clone)]
pub struct XSaveArea {
    pub bytes: [u8; XSAVE_AREA_BYTES],
}

impl XSaveArea {
    pub const ZERO: Self = Self {
        bytes: [0u8; XSAVE_AREA_BYTES],
    };

    /// Resets the save buffer and initializes default x87 `FCW` (`0x037F`) and `MXCSR` (`0x1F80`).
    pub fn init_default(&mut self) {
        self.bytes.fill(0);
        // Legacy FXSAVE/XSAVE header offsets: FCW (+0..+2) = 0x037F, MXCSR (+24..+28) = 0x1F80
        self.bytes[0] = 0x7F;
        self.bytes[1] = 0x03;
        self.bytes[24] = 0x80;
        self.bytes[25] = 0x1F;
    }
}

static XSAVE_MODE_ATOMIC: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);
static XSAVE_XCR0_ATOMIC: AtomicU64 = AtomicU64::new(XCR0_X87 | XCR0_SSE);
static XSAVE_SIZE_ATOMIC: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(512);
static XSAVE_AVX_ATOMIC: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

#[inline(always)]
unsafe fn enable_sse_cr0_cr4() {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        let mut cr0: u64;
        core::arch::asm!("mov {}, cr0", out(reg) cr0, options(nomem, nostack));
        // Clear EM (bit 2) & TS (bit 3); set MP (bit 1) so x87/SSE/AVX never #NM/#UD in Ring-3.
        let new_cr0 = (cr0 & !((1u64 << 2) | (1u64 << 3))) | (1u64 << 1);
        if new_cr0 != cr0 {
            core::arch::asm!("mov cr0, {}", in(reg) new_cr0, options(nomem, nostack));
        }
        let mut cr4: u64;
        core::arch::asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack));
        let new_cr4 = cr4 | CR4_OSFXSR | CR4_OSXMMEXCPT;
        if new_cr4 != cr4 {
            core::arch::asm!("mov cr4, {}", in(reg) new_cr4, options(nomem, nostack));
        }
    }
}

#[cfg(all(target_arch = "x86_64", not(kani)))]
#[inline(always)]
unsafe fn write_xcr0(mask: u64) {
    let lo = mask as u32;
    let hi = (mask >> 32) as u32;
    unsafe {
        core::arch::asm!(
            ".byte 0x0f, 0x01, 0xd1", // xsetbv
            in("ecx") 0u32,
            in("eax") lo,
            in("edx") hi,
            options(nomem, nostack, preserves_flags)
        );
    }
}

/// Detects CPUID `01H:ECX[26]` (`XSAVE`), `01H:ECX[28]` (`AVX`), and leaf `0DH` subleaves `0..=1`,
/// enables `CR4.OSXSAVE` and programs `XCR0` (x87 + SSE + AVX when supported), with clean
/// `FXSAVE`/`FXRSTOR` fallback on minimal CPUs.
pub fn init_xsave_hardware() -> XSaveCaps {
    let mut caps = XSaveCaps::FALLBACK;

    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        enable_sse_cr0_cr4();
        let max_std = core::arch::x86_64::__cpuid(0x0000_0000).eax;
        if max_std >= 0x0D {
            let leaf1 = core::arch::x86_64::__cpuid(0x0000_0001);
            let has_xsave = (leaf1.ecx & (1 << 26)) != 0;
            let has_avx = (leaf1.ecx & (1 << 28)) != 0;

            if has_xsave {
                let mut cr4: u64;
                core::arch::asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack));
                if (cr4 & CR4_OSXSAVE) == 0 {
                    cr4 |= CR4_OSXSAVE;
                    core::arch::asm!("mov cr4, {}", in(reg) cr4, options(nomem, nostack));
                }

                let leaf0d_0 = core::arch::x86_64::__cpuid_count(0x0000_000D, 0);
                let supported_low = leaf0d_0.eax as u64;
                let mut xcr0 = XCR0_X87 | XCR0_SSE;
                if has_avx && (supported_low & XCR0_AVX) != 0 {
                    xcr0 |= XCR0_AVX;
                }
                xcr0 &= supported_low | XCR0_X87;
                if (xcr0 & XCR0_X87) == 0 {
                    xcr0 |= XCR0_X87;
                }
                write_xcr0(xcr0);

                let after_0d_0 = core::arch::x86_64::__cpuid_count(0x0000_000D, 0);
                let mut save_size = after_0d_0.ebx;
                if (save_size as usize) > XSAVE_AREA_BYTES {
                    // Fallback to x87 + SSE only if extended AVX state exceeds static 2048B slot.
                    xcr0 = (XCR0_X87 | XCR0_SSE) & (supported_low | XCR0_X87);
                    write_xcr0(xcr0);
                    save_size = core::arch::x86_64::__cpuid_count(0x0000_000D, 0).ebx;
                }

                let leaf0d_1 = core::arch::x86_64::__cpuid_count(0x0000_000D, 1);
                let has_xsaveopt = (leaf0d_1.eax & 1) != 0;

                caps.supported = true;
                caps.osxsave_active = true;
                caps.xsaveopt_active = has_xsaveopt;
                caps.avx_active = (xcr0 & XCR0_AVX) != 0;
                caps.xcr0_mask = xcr0;
                caps.save_size = save_size.max(576);
                caps.mode = if has_xsaveopt {
                    XSaveMode::XSaveOpt
                } else {
                    XSaveMode::XSave
                };
            }
        }
    }

    XSAVE_MODE_ATOMIC.store(caps.mode as u8, Ordering::Release);
    XSAVE_XCR0_ATOMIC.store(caps.xcr0_mask, Ordering::Release);
    XSAVE_SIZE_ATOMIC.store(caps.save_size, Ordering::Release);
    XSAVE_AVX_ATOMIC.store(caps.avx_active, Ordering::Release);
    caps
}

/// Mirrors BSP's `CR4.OSFXSR`, `CR4.OSXSAVE`, and `XCR0` vector state mask onto an AP core.
pub fn enable_xsave_on_ap() {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        enable_sse_cr0_cr4();
        let max_std = core::arch::x86_64::__cpuid(0).eax;
        let has_xsave = if max_std >= 1 {
            (core::arch::x86_64::__cpuid(1).ecx & (1 << 26)) != 0
        } else {
            false
        };
        let mode = XSAVE_MODE_ATOMIC.load(Ordering::Acquire);
        if has_xsave && mode != XSaveMode::FxSave as u8 {
            let mut cr4: u64;
            core::arch::asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack));
            if (cr4 & CR4_OSXSAVE) == 0 {
                cr4 |= CR4_OSXSAVE;
                core::arch::asm!("mov cr4, {}", in(reg) cr4, options(nomem, nostack));
            }
            let xcr0 = XSAVE_XCR0_ATOMIC.load(Ordering::Acquire);
            write_xcr0(xcr0);
        }
    }
}

/// Saves the outgoing Ring-3 domain's x87/SSE/AVX register state into `area` using `XSAVEOPT`,
/// `XSAVE`, or `FXSAVE64` fallback.
///
/// # Safety
/// Caller must invoke from Ring-0 with `area` 64-byte aligned and interrupts disabled / non-preemptible.
#[inline]
pub unsafe fn xsave_save(area: &mut XSaveArea) {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        let ptr = area.bytes.as_mut_ptr() as u64;
        if (ptr & 63) != 0 {
            return;
        }
        let mode = XSAVE_MODE_ATOMIC.load(Ordering::Acquire);
        let mask = XSAVE_XCR0_ATOMIC.load(Ordering::Acquire);
        let lo = mask as u32;
        let hi = (mask >> 32) as u32;
        match mode {
            2 => core::arch::asm!(
                ".byte 0x48, 0x0f, 0xae, 0x37", // xsaveopt64 [rdi]
                in("rdi") ptr,
                in("eax") lo,
                in("edx") hi,
                options(nostack, preserves_flags)
            ),
            1 => core::arch::asm!(
                ".byte 0x48, 0x0f, 0xae, 0x27", // xsave64 [rdi]
                in("rdi") ptr,
                in("eax") lo,
                in("edx") hi,
                options(nostack, preserves_flags)
            ),
            _ => core::arch::asm!(
                ".byte 0x48, 0x0f, 0xae, 0x07", // fxsave64 [rdi]
                in("rdi") ptr,
                options(nostack, preserves_flags)
            ),
        }
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    let _ = area;
}

/// Restores the incoming Ring-3 domain's x87/SSE/AVX register state from `area` using `XRSTOR`
/// or `FXRSTOR64` fallback.
///
/// # Safety
/// Caller must invoke from Ring-0 with `area` initialized via `XSaveArea::init_default()` or `xsave_save`.
#[inline]
pub unsafe fn xsave_restore(area: &XSaveArea) {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        let ptr = area.bytes.as_ptr() as u64;
        if (ptr & 63) != 0 {
            return;
        }
        let mode = XSAVE_MODE_ATOMIC.load(Ordering::Acquire);
        let mask = XSAVE_XCR0_ATOMIC.load(Ordering::Acquire);
        let lo = mask as u32;
        let hi = (mask >> 32) as u32;
        if mode != 0 {
            core::arch::asm!(
                ".byte 0x48, 0x0f, 0xae, 0x2f", // xrstor64 [rdi]
                in("rdi") ptr,
                in("eax") lo,
                in("edx") hi,
                options(readonly, nostack, preserves_flags)
            );
        } else {
            core::arch::asm!(
                ".byte 0x48, 0x0f, 0xae, 0x0f", // fxrstor64 [rdi]
                in("rdi") ptr,
                options(readonly, nostack, preserves_flags)
            );
        }
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    let _ = area;
}

static TIMER_IRQ_TICKS: AtomicU64 = AtomicU64::new(0);
static IRQ_PENDING_MASK: AtomicU64 = AtomicU64::new(0);

#[inline(always)]
pub fn timer_irq_ticks() -> u64 {
    TIMER_IRQ_TICKS.load(Ordering::Relaxed)
}

#[inline(always)]
pub fn record_timer_tick(bit: u64) {
    TIMER_IRQ_TICKS.fetch_add(1, Ordering::Relaxed);
    IRQ_PENDING_MASK.fetch_or(bit, Ordering::Release);
}

#[inline(always)]
pub fn irq_pending_mask() -> u64 {
    IRQ_PENDING_MASK.load(Ordering::Acquire)
}

#[inline(always)]
pub fn take_irq_pending(bits: u64) -> bool {
    (IRQ_PENDING_MASK.fetch_and(!bits, Ordering::AcqRel) & bits) != 0
}

#[inline(always)]
pub fn clear_irq_pending() {
    IRQ_PENDING_MASK.store(0, Ordering::Release);
}

#[inline(always)]
pub fn signal_irq_wake(bits: u64) {
    IRQ_PENDING_MASK.fetch_or(bits, Ordering::Release);
}

/// Atomically enables interrupts for a single `hlt` cycle and disables them on wake.
///
/// # Safety
/// Must be called from Ring-0 with interrupts disabled (`IF=0`).
#[inline(always)]
pub unsafe fn halt_until_irq() {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        // On x86_64, `sti` defers interrupt delivery until after the following instruction,
        // so `sti; hlt` avoids the lost-wakeup race.
        core::arch::asm!("sti", "hlt", "cli", options(nomem, nostack));
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    core::hint::spin_loop();
}

/// Returns `true` if maskable hardware interrupts (`RFLAGS.IF`) are currently enabled.
#[inline(always)]
pub fn interrupts_enabled() -> bool {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        let rf: u64;
        core::arch::asm!("pushfq; pop {}", out(reg) rf, options(nomem, preserves_flags));
        (rf & 0x200) != 0
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    false
}

pub const KERNEL_CS: u16 = 0x08;
pub const KERNEL_DS: u16 = 0x10;
pub const USER_DS: u16 = 0x18 | 3;
pub const USER_CS: u16 = 0x20 | 3;
pub const TSS_SEL: u16 = 0x28;

const KERNEL_STACK_SIZE: usize = 32 * 1024;
#[repr(C, align(16))]
struct AlignedKernelStack([u8; KERNEL_STACK_SIZE]);
static mut KERNEL_RSP0_STACK: AlignedKernelStack = AlignedKernelStack([0; KERNEL_STACK_SIZE]);
static mut DF_IST_STACK: AlignedKernelStack = AlignedKernelStack([0; KERNEL_STACK_SIZE]);

#[repr(C)]
#[derive(Copy, Clone)]
pub struct CpuSyscallScratch {
    pub kernel_rsp: u64,
    pub saved_user_rsp: u64,
}

/// Unified Ring-3 register & hardware `iretq` context frame (`160` bytes, 20 qwords).
/// Shared cleanly between `SYSCALL`/`SYSRETQ` and preemptive `LAPIC` timer / IPI interrupts.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct TrapFrame {
    pub r15: u64,    // +0
    pub r14: u64,    // +8
    pub r13: u64,    // +16
    pub r12: u64,    // +24
    pub rbp: u64,    // +32
    pub rbx: u64,    // +40
    pub r11: u64,    // +48
    pub r10: u64,    // +56
    pub r9: u64,     // +64
    pub r8: u64,     // +72
    pub rsi: u64,    // +80
    pub rdi: u64,    // +88
    pub rdx: u64,    // +96
    pub rcx: u64,    // +104
    pub rax: u64,    // +112
    pub rip: u64,    // +120
    pub cs: u64,     // +128
    pub rflags: u64, // +136
    pub rsp: u64,    // +144
    pub ss: u64,     // +152
}

impl TrapFrame {
    pub const ZERO: Self = Self {
        r15: 0,
        r14: 0,
        r13: 0,
        r12: 0,
        rbp: 0,
        rbx: 0,
        r11: 0x202,
        rcx: 0,
        r9: 0,
        r8: 0,
        r10: 0,
        rdx: 0,
        rsi: 0,
        rdi: 0,
        rax: 0,
        rip: 0,
        cs: USER_CS as u64,
        rflags: 0x202,
        rsp: 0,
        ss: USER_DS as u64,
    };
}

/// Type alias preserved for compatibility with domain dispatch code.
pub type SyscallFrame = TrapFrame;

#[repr(C, packed)]
struct DescriptorTablePtr {
    limit: u16,
    base: u64,
}

#[repr(C, packed)]
#[derive(Copy, Clone)]
pub struct TaskStateSegment {
    _reserved1: u32,
    pub rsp0: u64,
    pub rsp1: u64,
    pub rsp2: u64,
    _reserved2: u64,
    pub ist: [u64; 7],
    _reserved3: u64,
    _reserved4: u16,
    pub iomap_base: u16,
}

impl TaskStateSegment {
    pub const fn new() -> Self {
        Self {
            _reserved1: 0,
            rsp0: 0,
            rsp1: 0,
            rsp2: 0,
            _reserved2: 0,
            ist: [0; 7],
            _reserved3: 0,
            _reserved4: 0,
            iomap_base: size_of::<Self>() as u16,
        }
    }
}

#[repr(C, align(16))]
#[derive(Copy, Clone)]
pub struct GdtTable {
    pub entries: [u64; 7],
}

#[inline(always)]
pub unsafe fn wrmsr(msr: u32, value: u64) {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        let low = value as u32;
        let high = (value >> 32) as u32;
        core::arch::asm!(
            "wrmsr",
            in("ecx") msr,
            in("eax") low,
            in("edx") high,
            options(nomem, nostack, preserves_flags)
        );
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    let _ = (msr, value);
}

#[inline(always)]
pub unsafe fn rdmsr(msr: u32) -> u64 {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        let low: u32;
        let high: u32;
        core::arch::asm!(
            "rdmsr",
            in("ecx") msr,
            out("eax") low,
            out("edx") high,
            options(nomem, nostack, preserves_flags)
        );
        ((high as u64) << 32) | (low as u64)
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    {
        let _ = msr;
        0
    }
}

/// Programs `IA32_GS_BASE` and `IA32_KERNEL_GS_BASE` on the current core to point at its
/// `CpuLocal` structure so both Ring-0 IRQs and Ring-3 `SYSCALL` entries access per-core state lock-free.
#[inline]
pub unsafe fn program_gs_bases(cpu_local_ptr: u64) {
    unsafe {
        wrmsr(IA32_GS_BASE, cpu_local_ptr);
        wrmsr(IA32_KERNEL_GS_BASE, cpu_local_ptr);
    }
}

unsafe fn populate_gdt_and_tss(
    gdt: &mut GdtTable,
    tss: &mut TaskStateSegment,
    rsp0_top: u64,
    df_ist_top: u64,
) {
    tss.rsp0 = rsp0_top;
    tss.ist[0] = df_ist_top;

    gdt.entries[0] = 0;
    gdt.entries[1] = 0x00AF_9A00_0000_FFFF; // Kernel CS 64 (0x08)
    gdt.entries[2] = 0x00CF_9200_0000_FFFF; // Kernel DS    (0x10)
    gdt.entries[3] = 0x00CF_F200_0000_FFFF; // User DS      (0x18)
    gdt.entries[4] = 0x00AF_FA00_0000_FFFF; // User CS 64   (0x20)

    let tss_addr = tss as *const TaskStateSegment as u64;
    let tss_limit = (size_of::<TaskStateSegment>() - 1) as u64;
    gdt.entries[5] = (tss_limit & 0xFFFF)
        | ((tss_addr & 0x00FF_FFFF) << 16)
        | (0x89u64 << 40)
        | (((tss_limit >> 16) & 0xF) << 48)
        | (((tss_addr >> 24) & 0xFF) << 56);
    gdt.entries[6] = tss_addr >> 32;
}

unsafe fn load_gdt_tss_and_syscall_msrs(gdt: &GdtTable, cpu_local_ptr: u64) {
    let gdtr = DescriptorTablePtr {
        limit: (size_of::<GdtTable>() - 1) as u16,
        base: gdt as *const GdtTable as u64,
    };

    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        core::arch::asm!(
            "lgdt [{gdtr}]",
            "push {kcs}",
            "lea rax, [rip + 2f]",
            "push rax",
            "retfq",
            "2:",
            "mov ax, {kds}",
            "mov ds, ax",
            "mov es, ax",
            "mov ss, ax",
            "ltr {tss:x}",
            gdtr = in(reg) &gdtr,
            kcs = const KERNEL_CS as u64,
            kds = const KERNEL_DS,
            tss = in(reg) TSS_SEL,
            out("rax") _,
        );

        let mut cr4: u64;
        core::arch::asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack));
        let cleared = cr4 & !((1u64 << 20) | (1u64 << 21));
        if cleared != cr4 {
            core::arch::asm!("mov cr4, {}", in(reg) cleared, options(nomem, nostack));
        }
    }

    const IA32_EFER: u32 = 0xC000_0080;
    const IA32_STAR: u32 = 0xC000_0081;
    const IA32_LSTAR: u32 = 0xC000_0082;
    const IA32_FMASK: u32 = 0xC000_0084;

    unsafe {
        let efer = rdmsr(IA32_EFER);
        let ext_max = core::arch::x86_64::__cpuid(0x8000_0000).eax;
        let has_nx = if ext_max >= 0x8000_0001 {
            (core::arch::x86_64::__cpuid(0x8000_0001).edx & (1 << 20)) != 0
        } else {
            false
        };
        let mut efer_val = efer | 1;
        if has_nx {
            efer_val |= 1 << 11;
        }
        wrmsr(IA32_EFER, efer_val);
        wrmsr(IA32_STAR, ((0x0010u64) << 48) | ((KERNEL_CS as u64) << 32));
        wrmsr(IA32_LSTAR, syscall_trampoline as *const () as u64);
        wrmsr(IA32_FMASK, 0x200);
        program_gs_bases(cpu_local_ptr);
    }
}

pub fn init_gdt_tss_idt_and_syscall() {
    unsafe {
        let stack_top =
            (core::ptr::addr_of!(KERNEL_RSP0_STACK) as u64 + KERNEL_STACK_SIZE as u64) & !0xFu64;
        let df_ist_top =
            (core::ptr::addr_of!(DF_IST_STACK) as u64 + KERNEL_STACK_SIZE as u64) & !0xFu64;

        let (gdt, tss, bsp_local_ptr) = crate::arch::smp::init_bsp_cpu_local(stack_top, df_ist_top);
        populate_gdt_and_tss(gdt, tss, stack_top, df_ist_top);
        load_gdt_tss_and_syscall_msrs(gdt, bsp_local_ptr);
        crate::arch::idt::init_idt_gates();
        crate::mm::paging::init_pat_wc();
    }
}

/// Initializes a dedicated GDT, 64-bit TSS, shared IDT reference, `IA32_GS_BASE`,
/// `IA32_KERNEL_GS_BASE`, and `SYSCALL` MSRs on an AP core.
///
/// # Safety
/// Caller must supply unique per-core `gdt`, `tss`, `cpu_local_ptr`, and valid stack tops.
pub unsafe fn load_ap_gdt_tss_idt_and_syscall(
    gdt: &mut GdtTable,
    tss: &mut TaskStateSegment,
    cpu_local_ptr: u64,
    rsp0_top: u64,
    df_ist_top: u64,
) {
    unsafe {
        populate_gdt_and_tss(gdt, tss, rsp0_top, df_ist_top);
        load_gdt_tss_and_syscall_msrs(gdt, cpu_local_ptr);
        crate::arch::idt::load_shared_idt();
    }
}

pub unsafe fn remap_and_mask_pic() {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        use crate::arch::serial::outb;
        outb(0x20, 0x11); // ICW1: initialize master PIC + expect ICW4
        outb(0xA0, 0x11); // ICW1: initialize slave PIC + expect ICW4
        outb(0x21, 0x20); // ICW2: master vector offset = 0x20 (32)
        outb(0xA1, 0x28); // ICW2: slave vector offset  = 0x28 (40)
        outb(0x21, 0x04); // ICW3: slave wired on IRQ2
        outb(0xA1, 0x02); // ICW3: slave cascade identity
        outb(0x21, 0x01); // ICW4: 8086/88 mode
        outb(0xA1, 0x01);
        outb(0x21, 0xF8); // Unmask IRQ0 (timer), IRQ1 (keyboard), IRQ2 (cascade); mask rest
        outb(0xA1, 0xEF); // Unmask IRQ12 (slave line 4, pointer); mask rest
    }
}

pub extern "x86-interrupt" fn irq1_input_handler(_frame: crate::arch::idt::InterruptFrame) {
    IRQ_PENDING_MASK.fetch_or(IRQ_BIT_INPUT, Ordering::Release);
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        crate::arch::serial::outb(0x20, 0x20);
    }
}

pub extern "x86-interrupt" fn irq12_input_handler(_frame: crate::arch::idt::InterruptFrame) {
    IRQ_PENDING_MASK.fetch_or(IRQ_BIT_INPUT, Ordering::Release);
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        crate::arch::serial::outb(0xA0, 0x20);
        crate::arch::serial::outb(0x20, 0x20);
    }
}

pub extern "x86-interrupt" fn pic_master_irq_handler(_frame: crate::arch::idt::InterruptFrame) {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        crate::arch::serial::outb(0x20, 0x20);
    }
}

pub extern "x86-interrupt" fn pic_slave_irq_handler(_frame: crate::arch::idt::InterruptFrame) {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        crate::arch::serial::outb(0xA0, 0x20);
        crate::arch::serial::outb(0x20, 0x20);
    }
}

#[inline(always)]
pub fn halt_forever() -> ! {
    loop {
        #[cfg(all(target_arch = "x86_64", not(kani)))]
        unsafe {
            core::arch::asm!("cli; hlt", options(nomem, nostack));
        }
        #[cfg(not(all(target_arch = "x86_64", not(kani))))]
        core::hint::spin_loop();
    }
}

/// Naked `SYSCALL` entry trampoline saving a complete unified `TrapFrame`,
/// invoking `kernel_syscall_dispatch(&mut TrapFrame) -> next_cr3`.
///
/// - Fast path (`rax == 0`): returns to the caller in Ring-3 via `sysretq`.
/// - Context switch (`rax != 0`): loads target CR3 (preserving PCID + bit-63) and returns
///   to the scheduled domain via `iretq` so both syscall-paused and LAPIC-preempted
///   domains resume with bit-exact registers.
#[cfg(all(target_arch = "x86_64", not(kani)))]
#[naked]
pub unsafe extern "C" fn syscall_trampoline() {
    unsafe {
        core::arch::naked_asm!(
            "swapgs",
            "mov gs:[8], rsp",
            "mov rsp, gs:[0]",
            // Build hardware iretq tail at top of TrapFrame: [ss, rsp, rflags, cs, rip]
            "push {uds_q}",
            "push qword ptr gs:[8]",
            "push r11",
            "push {ucs_q}",
            "push rcx",
            // Push 15 GPRs in exact TrapFrame order
            "push rax",
            "push rcx",
            "push rdx",
            "push rdi",
            "push rsi",
            "push r8",
            "push r9",
            "push r10",
            "push r11",
            "push rbx",
            "push rbp",
            "push r12",
            "push r13",
            "push r14",
            "push r15",
            "mov rdi, rsp",
            "call {dispatch}",
            "test rax, rax",
            "jnz 2f",
            // Fast syscall return via sysretq
            "pop r15",
            "pop r14",
            "pop r13",
            "pop r12",
            "pop rbp",
            "pop rbx",
            "pop r11",
            "pop r10",
            "pop r9",
            "pop r8",
            "pop rsi",
            "pop rdi",
            "pop rdx",
            "pop rcx",
            "pop rax",
            "mov rcx, [rsp]",
            "mov r11, [rsp + 16]",
            "mov rsp, [rsp + 24]",
            "swapgs",
            "sysretq",
            // Context-switch return via iretq
            "2:",
            "mov rcx, cr3",
            "mov r8, rax",
            "shl r8, 1",
            "shl rcx, 1",
            "cmp r8, rcx",
            "je 3f",
            "mov cr3, rax",
            "3:",
            "pop r15",
            "pop r14",
            "pop r13",
            "pop r12",
            "pop rbp",
            "pop rbx",
            "pop r11",
            "pop r10",
            "pop r9",
            "pop r8",
            "pop rsi",
            "pop rdi",
            "pop rdx",
            "pop rcx",
            "pop rax",
            "swapgs",
            "iretq",
            uds_q = const USER_DS as u64,
            ucs_q = const USER_CS as u64,
            dispatch = sym crate::proc::domain::kernel_syscall_dispatch,
        );
    }
}

#[cfg(not(all(target_arch = "x86_64", not(kani))))]
pub unsafe extern "C" fn syscall_trampoline() {}

/// Transitions CPU from Ring-0 into a Ring-3 domain using a complete `TrapFrame` via `iretq`,
/// programming `IA32_KERNEL_GS_BASE = cpu_local_ptr` and clearing `IA32_GS_BASE = 0`.
///
/// # Safety
/// Caller must ensure `cr3_val` maps `frame.rip`, `frame.rsp`, and any arguments with `FLAG_USER`,
/// and `frame` resides in upper-half kernel virtual memory shared across all page tables.
pub unsafe fn enter_ring3_trapframe(cr3_val: u64, cpu_local_ptr: u64, frame: &TrapFrame) -> ! {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        let frame_ptr = frame as *const TrapFrame as u64;
        core::arch::asm!(
            "cli",
            // Preserve frame_ptr in rdi, cr3_val in rsi, cpu_local_ptr in rdx
            "mov eax, edx",
            "shr rdx, 32",
            "mov ecx, 0xC0000102", // IA32_KERNEL_GS_BASE
            "wrmsr",
            "xor eax, eax",
            "xor edx, edx",
            "mov ecx, 0xC0000101", // IA32_GS_BASE
            "wrmsr",
            "mov rcx, cr3",
            "mov r8, rsi",
            "shl r8, 1",
            "shl rcx, 1",
            "cmp r8, rcx",
            "je 2f",
            "mov cr3, rsi",
            "2:",
            "mov ax, {uds}",
            "mov ds, ax",
            "mov es, ax",
            // Push hardware iretq frame [ss, rsp, rflags, cs, rip]
            "push qword ptr [rdi + 152]",
            "push qword ptr [rdi + 144]",
            "push qword ptr [rdi + 136]",
            "push qword ptr [rdi + 128]",
            "push qword ptr [rdi + 120]",
            // Restore all 15 GPRs cleanly (rdi last)
            "mov r15, [rdi + 0]",
            "mov r14, [rdi + 8]",
            "mov r13, [rdi + 16]",
            "mov r12, [rdi + 24]",
            "mov rbp, [rdi + 32]",
            "mov rbx, [rdi + 40]",
            "mov r11, [rdi + 48]",
            "mov r10, [rdi + 56]",
            "mov r9,  [rdi + 64]",
            "mov r8,  [rdi + 72]",
            "mov rsi, [rdi + 80]",
            "mov rdx, [rdi + 96]",
            "mov rcx, [rdi + 104]",
            "mov rax, [rdi + 112]",
            "mov rdi, [rdi + 88]",
            "iretq",
            in("rdi") frame_ptr,
            in("rsi") cr3_val,
            in("rdx") cpu_local_ptr,
            uds = const USER_DS,
            options(noreturn)
        );
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    {
        let _ = (cr3_val, cpu_local_ptr, frame);
        halt_forever();
    }
}

/// Transitions CPU from Ring-0 into an initial Ring-3 domain entry via `iretq`.
///
/// # Safety
/// Caller must ensure `pml4_phys`, `entry_rip`, `user_rsp`, and `handoff_vaddr` are mapped
/// with `USER_ACCESSIBLE` permissions inside `pml4_phys`.
pub unsafe fn enter_ring3(
    pml4_phys: u64,
    entry_rip: u64,
    user_rsp: u64,
    handoff_vaddr: u64,
) -> ! {
    let mut tf = TrapFrame::ZERO;
    tf.rip = entry_rip;
    tf.rsp = user_rsp;
    tf.rdi = handoff_vaddr;
    tf.rflags = 0x202;
    let cpu_ptr = crate::arch::smp::current_cpu_ptr();
    unsafe { enter_ring3_trapframe(pml4_phys, cpu_ptr, &tf) }
}
