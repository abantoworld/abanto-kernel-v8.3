//! x86_64 Shared Interrupt Descriptor Table (IDT), Preemptive LAPIC Timer ISR (0x20),
//! Hardware IPI TLB Shootdown ISR (0xF0), and Fault Handlers (`#![no_std]`, zero-heap).

use crate::arch::apic::{
    is_lapic_in_service, lapic_eoi, process_local_tlb_shootdown, record_hw_irq,
    IPI_TLB_SHOOTDOWN_VECTOR, IRQ_VEC_DOORBELL, IRQ_VEC_MSI_BASE, IRQ_VEC_NIC, IRQ_VEC_NVME,
    IRQ_VEC_SERIAL, IRQ_VEC_XHCI, LAPIC_SPURIOUS_VECTOR, LAPIC_TIMER_VECTOR,
};
use crate::arch::cpu::{
    halt_forever, irq12_input_handler, irq1_input_handler, pic_master_irq_handler,
    pic_slave_irq_handler, record_timer_tick, remap_and_mask_pic, signal_irq_wake, TrapFrame,
    IRQ_BIT_DOORBELL, IRQ_BIT_INPUT, IRQ_BIT_IO, IRQ_BIT_NET, IRQ_BIT_SERIAL, IRQ_BIT_TIMER,
    KERNEL_CS,
};
use core::mem::size_of;

#[repr(C, packed)]
#[derive(Copy, Clone)]
pub struct IdtEntry {
    offset_low: u16,
    selector: u16,
    ist: u8,
    type_attr: u8,
    offset_mid: u16,
    offset_high: u32,
    zero: u32,
}

impl IdtEntry {
    const fn missing() -> Self {
        Self {
            offset_low: 0,
            selector: 0,
            ist: 0,
            type_attr: 0,
            offset_mid: 0,
            offset_high: 0,
            zero: 0,
        }
    }

    pub fn set_handler(&mut self, handler_addr: u64, ist: u8, dpl3: bool) {
        self.offset_low = handler_addr as u16;
        self.selector = KERNEL_CS;
        self.ist = ist & 0x7;
        self.type_attr = if dpl3 { 0xEE } else { 0x8E };
        self.offset_mid = (handler_addr >> 16) as u16;
        self.offset_high = (handler_addr >> 32) as u32;
        self.zero = 0;
    }
}

#[repr(C, align(16))]
pub struct IdtTable {
    entries: [IdtEntry; 256],
}

static mut IDT: IdtTable = IdtTable {
    entries: [IdtEntry::missing(); 256],
};

#[repr(C, packed)]
struct IdtDescriptor {
    limit: u16,
    base: u64,
}

#[inline(always)]
fn hw_irq_common_dispatch(vector: u8) {
    crate::nucleus::time_travel::record_flight_event(
        crate::nucleus::time_travel::FLIGHT_KIND_IRQ,
        vector as u16,
        0,
        0,
    );
    record_hw_irq(vector);
    match vector {
        IRQ_VEC_NVME => {
            crate::hw::nvme::on_nvme_irq();
        }
        IRQ_VEC_NIC => {
            crate::hw::nic::on_nic_irq();
        }
        IRQ_VEC_XHCI => {
            signal_irq_wake(IRQ_BIT_INPUT);
        }
        IRQ_VEC_SERIAL => {
            crate::arch::serial::on_serial_irq();
        }
        IRQ_VEC_DOORBELL => {
            signal_irq_wake(IRQ_BIT_DOORBELL);
        }
        _ => {
            signal_irq_wake(IRQ_BIT_IO | IRQ_BIT_NET);
        }
    }

    if is_lapic_in_service(vector) {
        lapic_eoi();
    } else if (32..48).contains(&vector) {
        #[cfg(all(target_arch = "x86_64", not(kani)))]
        unsafe {
            if vector >= 40 {
                crate::arch::serial::outb(0xA0, 0x20);
            }
            crate::arch::serial::outb(0x20, 0x20);
        }
    } else {
        lapic_eoi();
    }
}

macro_rules! def_hw_irq_stub {
    ($name:ident, $vec:expr) => {
        extern "x86-interrupt" fn $name(_frame: InterruptFrame) {
            hw_irq_common_dispatch($vec);
        }
    };
}

def_hw_irq_stub!(hw_irq_30_handler, 0x30);
def_hw_irq_stub!(hw_irq_31_handler, 0x31);
def_hw_irq_stub!(hw_irq_32_handler, 0x32);
def_hw_irq_stub!(hw_irq_33_handler, 0x33);
def_hw_irq_stub!(hw_irq_34_handler, 0x34);
def_hw_irq_stub!(hw_irq_35_handler, 0x35);
def_hw_irq_stub!(hw_irq_36_handler, 0x36);
def_hw_irq_stub!(hw_irq_37_handler, 0x37);
def_hw_irq_stub!(hw_irq_38_handler, 0x38);
def_hw_irq_stub!(hw_irq_39_handler, 0x39);
def_hw_irq_stub!(hw_irq_3a_handler, 0x3A);
def_hw_irq_stub!(hw_irq_3b_handler, 0x3B);
def_hw_irq_stub!(hw_irq_3c_handler, 0x3C);
def_hw_irq_stub!(hw_irq_3d_handler, 0x3D);
def_hw_irq_stub!(hw_irq_3e_handler, 0x3E);
def_hw_irq_stub!(hw_irq_3f_handler, 0x3F);

extern "x86-interrupt" fn irq4_serial_handler(_frame: InterruptFrame) {
    crate::arch::serial::on_serial_irq();
    signal_irq_wake(IRQ_BIT_SERIAL);
    if is_lapic_in_service(36) {
        lapic_eoi();
    } else {
        #[cfg(all(target_arch = "x86_64", not(kani)))]
        unsafe {
            crate::arch::serial::outb(0x20, 0x20);
        }
    }
}

/// Loads the shared 256-entry IDT into the calling core's IDTR (`lidt`).
#[inline]
pub unsafe fn load_shared_idt() {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        let idtr = IdtDescriptor {
            limit: (size_of::<IdtTable>() - 1) as u16,
            base: core::ptr::addr_of!(IDT) as u64,
        };
        core::arch::asm!("lidt [{idtr}]", idtr = in(reg) &idtr, options(nostack, preserves_flags));
    }
}

/// Populates all CPU exception gates, legacy PIC IRQ0..15 remapped gates,
/// LAPIC timer preemption vector (`0x20`), PCIe MSI-X/MSI vectors (`0x30..=0x3F`),
/// and IPI TLB shootdown vector (`0xF0`).
pub unsafe fn init_idt_gates() {
    unsafe {
        IDT.entries[6].set_handler(ud_handler as *const () as u64, 0, false);
        IDT.entries[8].set_handler(df_handler as *const () as u64, 1, false);
        IDT.entries[13].set_handler(gp_handler as *const () as u64, 0, false);
        IDT.entries[14].set_handler(pf_handler as *const () as u64, 0, false);

        remap_and_mask_pic();
        let master_irq = pic_master_irq_handler as *const () as u64;
        let slave_irq = pic_slave_irq_handler as *const () as u64;
        let mut vec = 32usize;
        while vec < 40 {
            IDT.entries[vec].set_handler(master_irq, 0, false);
            vec += 1;
        }
        while vec < 48 {
            IDT.entries[vec].set_handler(slave_irq, 0, false);
            vec += 1;
        }

        // Vector 0x20 (32): Preemptive LAPIC Timer (+ PIT fallback during early boot)
        IDT.entries[LAPIC_TIMER_VECTOR as usize]
            .set_handler(lapic_timer_isr_trampoline as *const () as u64, 0, false);
        IDT.entries[33].set_handler(irq1_input_handler as *const () as u64, 0, false);
        IDT.entries[36].set_handler(irq4_serial_handler as *const () as u64, 0, false);
        IDT.entries[44].set_handler(irq12_input_handler as *const () as u64, 0, false);

        // Vectors 0x30..=0x3F (48..=63): Per-Core PCIe MSI-X / MSI / IOAPIC Hardware IRQs
        let msi_handlers: [u64; 16] = [
            hw_irq_30_handler as *const () as u64,
            hw_irq_31_handler as *const () as u64,
            hw_irq_32_handler as *const () as u64,
            hw_irq_33_handler as *const () as u64,
            hw_irq_34_handler as *const () as u64,
            hw_irq_35_handler as *const () as u64,
            hw_irq_36_handler as *const () as u64,
            hw_irq_37_handler as *const () as u64,
            hw_irq_38_handler as *const () as u64,
            hw_irq_39_handler as *const () as u64,
            hw_irq_3a_handler as *const () as u64,
            hw_irq_3b_handler as *const () as u64,
            hw_irq_3c_handler as *const () as u64,
            hw_irq_3d_handler as *const () as u64,
            hw_irq_3e_handler as *const () as u64,
            hw_irq_3f_handler as *const () as u64,
        ];
        for (off, &addr) in msi_handlers.iter().enumerate() {
            IDT.entries[(IRQ_VEC_MSI_BASE as usize) + off].set_handler(addr, 0, false);
        }

        // Vector 0xF0 (240): Hardware IPI TLB Shootdown
        IDT.entries[IPI_TLB_SHOOTDOWN_VECTOR as usize]
            .set_handler(ipi_tlb_shootdown_trampoline as *const () as u64, 0, false);
        // Vector 0xFF (255): LAPIC Spurious Interrupt
        IDT.entries[LAPIC_SPURIOUS_VECTOR as usize]
            .set_handler(lapic_spurious_handler as *const () as u64, 0, false);

        load_shared_idt();
    }
}

#[repr(C)]
pub struct InterruptFrame {
    pub rip: u64,
    pub cs: u64,
    pub rflags: u64,
    pub rsp: u64,
    pub ss: u64,
}

#[inline(always)]
unsafe fn ensure_kernel_gs_for_fault(cs: u64) {
    if (cs & 3) == 3 {
        #[cfg(all(target_arch = "x86_64", not(kani)))]
        unsafe {
            core::arch::asm!("swapgs", options(nomem, nostack, preserves_flags));
        }
    }
}

extern "x86-interrupt" fn ud_handler(frame: InterruptFrame) {
    unsafe { ensure_kernel_gs_for_fault(frame.cs) };
    let dom_id = crate::proc::domain::active_domain_id();
    crate::nucleus::time_travel::record_flight_event(
        crate::nucleus::time_travel::FLIGHT_KIND_TRAP,
        6,
        frame.rip,
        dom_id as i64,
    );
    if dom_id != 0 {
        crate::proc::gdi_mgr::revoke_domain_gdi_resources(dom_id);
        let _ = crate::proc::grant_revoke_all_for_domain(dom_id);
        crate::nucleus::hardware_inventory::watchdog_mark_faulted(dom_id, false);
        let _ = crate::nucleus::akb_watchdog_sweep(0);
    }
    crate::kprintln!(
        "[FAULT #UD] cpu={} domain={} rip={:#x} cs={:#x}",
        crate::arch::smp::current_cpu_id(),
        dom_id,
        frame.rip,
        frame.cs
    );
    if (frame.cs & 3) == 3 {
        return;
    }
    halt_forever();
}

extern "x86-interrupt" fn df_handler(frame: InterruptFrame, err: u64) -> ! {
    unsafe { ensure_kernel_gs_for_fault(frame.cs) };
    crate::nucleus::time_travel::record_flight_event(
        crate::nucleus::time_travel::FLIGHT_KIND_TRAP,
        8,
        frame.rip,
        err as i64,
    );
    crate::kprintln!(
        "[FAULT #DF] cpu={} err={:#x} rip={:#x} cs={:#x} rsp={:#x}",
        crate::arch::smp::current_cpu_id(),
        err,
        frame.rip,
        frame.cs,
        frame.rsp
    );
    halt_forever();
}

extern "x86-interrupt" fn gp_handler(frame: InterruptFrame, err: u64) {
    unsafe { ensure_kernel_gs_for_fault(frame.cs) };
    let dom_id = crate::proc::domain::active_domain_id();
    crate::nucleus::time_travel::record_flight_event(
        crate::nucleus::time_travel::FLIGHT_KIND_TRAP,
        13,
        frame.rip,
        err as i64,
    );
    if dom_id != 0 {
        crate::proc::gdi_mgr::revoke_domain_gdi_resources(dom_id);
        let _ = crate::proc::grant_revoke_all_for_domain(dom_id);
        crate::nucleus::hardware_inventory::watchdog_mark_faulted(dom_id, false);
        let _ = crate::nucleus::akb_watchdog_sweep(0);
    }
    crate::kprintln!(
        "[FAULT #GP] cpu={} domain={} err={:#x} rip={:#x} cs={:#x}",
        crate::arch::smp::current_cpu_id(),
        dom_id,
        err,
        frame.rip,
        frame.cs
    );
    if (frame.cs & 3) == 3 {
        return;
    }
    halt_forever();
}

extern "x86-interrupt" fn pf_handler(frame: InterruptFrame, err: u64) {
    unsafe { ensure_kernel_gs_for_fault(frame.cs) };
    let cr2: u64;
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        core::arch::asm!("mov {}, cr2", out(reg) cr2, options(nomem, nostack));
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    {
        cr2 = 0;
    }
    let dom_id = crate::proc::domain::active_domain_id();
    crate::nucleus::time_travel::record_flight_event(
        crate::nucleus::time_travel::FLIGHT_KIND_TRAP,
        14,
        cr2,
        err as i64,
    );
    if dom_id != 0 {
        crate::proc::gdi_mgr::revoke_domain_gdi_resources(dom_id);
        let _ = crate::proc::grant_revoke_all_for_domain(dom_id);
        crate::proc::shield_record_page_fault(dom_id);
        let (verdict, _) = crate::proc::shield_evaluate_and_adapt(dom_id, false);
        let quarantine = verdict == crate::proc::ai_shield::BehavioralVerdict::Quarantined;
        crate::nucleus::hardware_inventory::watchdog_mark_faulted(dom_id, quarantine);
        let _ = crate::nucleus::akb_watchdog_sweep(0);
        crate::kprintln!(
            "[FAULT #PF] cpu={} domain={} verdict={:?} cr2={:#x} err={:#x} rip={:#x} cs={:#x}",
            crate::arch::smp::current_cpu_id(),
            dom_id,
            verdict,
            cr2,
            err,
            frame.rip,
            frame.cs
        );
        if (frame.cs & 3) == 3 {
            return;
        }
    } else {
        crate::kprintln!(
            "[FAULT #PF] cpu={} cr2={:#x} err={:#x} rip={:#x} cs={:#x}",
            crate::arch::smp::current_cpu_id(),
            cr2,
            err,
            frame.rip,
            frame.cs
        );
    }
    halt_forever();
}

extern "x86-interrupt" fn lapic_spurious_handler(_frame: InterruptFrame) {
    // Spurious interrupts MUST NOT send EOI per Intel SDM Vol. 3A 10.9.
}

/// Rust handler invoked by `lapic_timer_isr_trampoline` (vector `0x20`).
/// Drives TSC-Deadline ChronoPulse watchdog sweep, TLB shootdown, and preemptive scheduling.
#[no_mangle]
pub extern "C" fn lapic_timer_irq_dispatch(frame: &mut TrapFrame) -> u64 {
    if is_lapic_in_service(LAPIC_TIMER_VECTOR) {
        lapic_eoi();
    } else {
        #[cfg(all(target_arch = "x86_64", not(kani)))]
        unsafe {
            crate::arch::serial::outb(0x20, 0x20);
        }
    }

    record_timer_tick(IRQ_BIT_TIMER);
    crate::nucleus::time_travel::record_flight_event(
        crate::nucleus::time_travel::FLIGHT_KIND_IRQ,
        LAPIC_TIMER_VECTOR as u16,
        frame.rip,
        0,
    );
    let ticks = crate::arch::smp::current_cpu()
        .timer_ticks
        .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    process_local_tlb_shootdown();

    // Trigger deterministic self-healing watchdog sweep and live-patch epoch progression on BSP
    if crate::arch::smp::current_cpu_id() == 0 && (ticks & 0x3F) == 0 {
        let _ = crate::nucleus::live_patch::advance_quiescent_epoch();
        let _ = crate::nucleus::akb_watchdog_sweep(0);
    }

    if (frame.cs & 3) == 3 {
        crate::proc::scheduler::on_timer_tick_preempt(frame)
    } else {
        0
    }
}

/// Rust handler invoked by `ipi_tlb_shootdown_trampoline` (vector `0xF0`).
#[no_mangle]
pub extern "C" fn ipi_tlb_shootdown_dispatch() {
    process_local_tlb_shootdown();
    lapic_eoi();
}

#[cfg(all(target_arch = "x86_64", not(kani)))]
#[naked]
pub unsafe extern "C" fn lapic_timer_isr_trampoline() {
    unsafe {
        core::arch::naked_asm!(
            "test qword ptr [rsp + 8], 3",
            "jz 2f",
            "swapgs",
            "2:",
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
            "call {handler}",
            "test rax, rax",
            "jz 3f",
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
            "test qword ptr [rsp + 8], 3",
            "jz 4f",
            "swapgs",
            "4:",
            "iretq",
            handler = sym lapic_timer_irq_dispatch,
        );
    }
}

#[cfg(not(all(target_arch = "x86_64", not(kani))))]
pub unsafe extern "C" fn lapic_timer_isr_trampoline() {}

#[cfg(all(target_arch = "x86_64", not(kani)))]
#[naked]
pub unsafe extern "C" fn ipi_tlb_shootdown_trampoline() {
    unsafe {
        core::arch::naked_asm!(
            "test qword ptr [rsp + 8], 3",
            "jz 2f",
            "swapgs",
            "2:",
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
            "call {handler}",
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
            "test qword ptr [rsp + 8], 3",
            "jz 3f",
            "swapgs",
            "3:",
            "iretq",
            handler = sym ipi_tlb_shootdown_dispatch,
        );
    }
}

#[cfg(not(all(target_arch = "x86_64", not(kani))))]
pub unsafe extern "C" fn ipi_tlb_shootdown_trampoline() {}
