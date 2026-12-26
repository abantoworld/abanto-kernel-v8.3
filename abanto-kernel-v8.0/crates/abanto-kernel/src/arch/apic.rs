//! Local APIC (xAPIC MMIO) Timer Calibration, Preemptive Quantums & Hardware IPI TLB Shootdown
//!
//! Strictly `#![no_std]` and zero-heap. All synchronization uses atomic registers & spin-locks
//! that poll pending local TLB shootdowns to prevent cross-core `IF=0` deadlocks.

use crate::arch::cpu::{rdmsr, wrmsr};
use crate::arch::serial::{inb, outb};
use crate::hw::pcie::{
    config_read16, config_read32, config_write16, config_write32, disable_pci_intx,
    find_pci_capability, pci_bar_mmio_phys, pci_interrupt_line, PciDeviceInfo,
};
use crate::mm::frame::hhdm_offset;
use crate::mm::paging::{
    flush_tlb_all, invlpg, invpcid_single_addr, invpcid_single_context, pcid_is_active, read_cr3,
    AddressSpace, FLAG_CACHE_DISABLE, FLAG_NO_EXECUTE, FLAG_PRESENT, FLAG_WRITABLE,
};
use core::sync::atomic::{fence, AtomicBool, AtomicU16, AtomicU32, AtomicU64, Ordering};

pub const LAPIC_TIMER_VECTOR: u8 = 0x20; // 32
pub const IRQ_VEC_NVME: u8 = 0x30; // 48
pub const IRQ_VEC_NIC: u8 = 0x31; // 49
pub const IRQ_VEC_XHCI: u8 = 0x32; // 50
pub const IRQ_VEC_SERIAL: u8 = 0x33; // 51
pub const IRQ_VEC_DOORBELL: u8 = 0x34; // 52
pub const IRQ_VEC_MSI_BASE: u8 = 0x30;
pub const IRQ_VEC_MSI_END: u8 = 0x3F;
pub const IPI_TLB_SHOOTDOWN_VECTOR: u8 = 0xF0; // 240
pub const LAPIC_SPURIOUS_VECTOR: u8 = 0xFF; // 255

const IOAPIC_DEFAULT_PHYS: u64 = 0xFEC0_0000;
const PCI_CAP_ID_MSI: u8 = 0x05;
const PCI_CAP_ID_MSIX: u8 = 0x11;

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum IrqRouteMode {
    Msix = 1,
    Msi = 2,
    LegacyIoapic = 3,
}

#[derive(Copy, Clone, Debug)]
pub struct PciIrqRoute {
    pub mode: IrqRouteMode,
    pub vector: u8,
    pub target_core: u32,
    pub lapic_id: u32,
    pub legacy_irq: u8,
    pub cap_offset: u8,
}

static HW_IRQ_SEQ: [AtomicU64; 16] = [const { AtomicU64::new(0) }; 16];

#[inline(always)]
pub fn record_hw_irq(vector: u8) {
    if (IRQ_VEC_MSI_BASE..=IRQ_VEC_MSI_END).contains(&vector) {
        let idx = (vector - IRQ_VEC_MSI_BASE) as usize;
        HW_IRQ_SEQ[idx].fetch_add(1, Ordering::AcqRel);
    }
}

#[inline(always)]
pub fn hw_irq_seq(vector: u8) -> u64 {
    if (IRQ_VEC_MSI_BASE..=IRQ_VEC_MSI_END).contains(&vector) {
        let idx = (vector - IRQ_VEC_MSI_BASE) as usize;
        HW_IRQ_SEQ[idx].load(Ordering::Acquire)
    } else {
        0
    }
}

const IA32_APIC_BASE_MSR: u32 = 0x1B;
const APIC_BASE_ENABLE: u64 = 1 << 11;
const APIC_BASE_ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;

// xAPIC MMIO Register Offsets
const LAPIC_REG_ID: usize = 0x020;
const LAPIC_REG_TPR: usize = 0x080;
const LAPIC_REG_EOI: usize = 0x0B0;
const LAPIC_REG_SVR: usize = 0x0F0;
const LAPIC_REG_ISR_BASE: usize = 0x100;
const LAPIC_REG_ESR: usize = 0x280;
const LAPIC_REG_ICR_LO: usize = 0x300;
const LAPIC_REG_ICR_HI: usize = 0x310;
const LAPIC_REG_LVT_TIMER: usize = 0x320;
const LAPIC_REG_TIMER_INIT: usize = 0x380;
const LAPIC_REG_TIMER_CUR: usize = 0x390;
const LAPIC_REG_TIMER_DIV: usize = 0x3E0;

const LAPIC_TIMER_PERIODIC: u32 = 1 << 17;
const LAPIC_TIMER_MASKED: u32 = 1 << 16;
const LAPIC_DIV_BY_16: u32 = 0x03;

/// Conservative fallback initial count for ~2 ms @ 62.5 MHz APIC bus clock (/16 = ~125,000).
const DEFAULT_2MS_TICKS: u32 = 125_000;

const APIC_BASE_EXTD: u64 = 1 << 10;
const X2APIC_MSR_BASE: u32 = 0x800;
const X2APIC_REG_ID: u32 = 0x802;
const X2APIC_REG_EOI: u32 = 0x80B;
const X2APIC_REG_ICR: u32 = 0x830;
const IA32_TSC_DEADLINE_MSR: u32 = 0x6E0;

static X2APIC_ACTIVE: AtomicBool = AtomicBool::new(false);
static TSC_DEADLINE_ACTIVE: AtomicBool = AtomicBool::new(false);
static ARAT_ACTIVE: AtomicBool = AtomicBool::new(false);

pub fn detect_x2apic_and_tsc_deadline() -> (bool, bool, bool) {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        let cpuid1 = core::arch::x86_64::__cpuid(1);
        let ecx = cpuid1.ecx;
        let x2apic = (ecx & (1 << 21)) != 0;
        let tsc_deadline = (ecx & (1 << 24)) != 0;
        let cpuid6 = core::arch::x86_64::__cpuid(6);
        let arat = (cpuid6.eax & (1 << 2)) != 0;
        X2APIC_ACTIVE.store(x2apic, Ordering::Release);
        TSC_DEADLINE_ACTIVE.store(tsc_deadline, Ordering::Release);
        ARAT_ACTIVE.store(arat, Ordering::Release);
        (x2apic, tsc_deadline, arat)
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    (false, false, false)
}

#[inline(always)]
pub fn x2apic_active() -> bool {
    X2APIC_ACTIVE.load(Ordering::Acquire)
}

#[inline(always)]
pub fn tsc_deadline_active() -> bool {
    TSC_DEADLINE_ACTIVE.load(Ordering::Acquire)
}

/// Ensures the calling core enables `IA32_APIC_BASE.EN` (bit 11) and `EXTD` (bit 10)
/// on MSR `0x1B` before any `0x800+` x2APIC MSR access can occur.
#[inline]
pub fn ensure_x2apic_msr_on_core() {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        let cpuid1 = core::arch::x86_64::__cpuid(1);
        let has_x2apic = (cpuid1.ecx & (1 << 21)) != 0;
        let cur = rdmsr(IA32_APIC_BASE_MSR);
        // Intel SDM Vol. 3A 10.12.1: transition through xAPIC (EN=1, EXTD=0) before x2APIC.
        if (cur & APIC_BASE_ENABLE) == 0 {
            wrmsr(IA32_APIC_BASE_MSR, (cur & !APIC_BASE_EXTD) | APIC_BASE_ENABLE);
        }
        let mut msr = rdmsr(IA32_APIC_BASE_MSR) | APIC_BASE_ENABLE;
        if has_x2apic && X2APIC_ACTIVE.load(Ordering::Acquire) {
            msr |= APIC_BASE_EXTD;
        } else if !has_x2apic {
            msr &= !APIC_BASE_EXTD;
        }
        wrmsr(IA32_APIC_BASE_MSR, msr);
    }
}

/// Issues a hardware INIT-SIPI-SIPI sequence targeting `dest_apic_id` with real-mode
/// startup vector page `sipi_page` (e.g., `0x08` -> physical `0x8000`).
pub fn send_init_sipi(dest_apic_id: u32, sipi_page: u8) {
    if !apic_is_initialized() {
        return;
    }
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        ensure_x2apic_msr_on_core();
        if X2APIC_ACTIVE.load(Ordering::Acquire) {
            let cpuid1 = core::arch::x86_64::__cpuid(1);
            if (cpuid1.ecx & (1 << 21)) != 0 {
                // Intel SDM Vol. 3A 10.12.9: x2APIC WRMSR to ICR is not serializing; fence first.
                core::arch::asm!("mfence", options(nostack, preserves_flags));
                // INIT Assert (Delivery Mode = 101, Level = 1)
                let init_icr = ((dest_apic_id as u64) << 32) | (0b101u64 << 8) | (1u64 << 14);
                wrmsr(X2APIC_REG_ICR, init_icr);
                for _ in 0..80_000 {
                    core::hint::spin_loop();
                }
                // SIPI #1 and #2 (Delivery Mode = 110)
                let sipi_icr = ((dest_apic_id as u64) << 32) | (0b110u64 << 8) | (sipi_page as u64);
                core::arch::asm!("mfence", options(nostack, preserves_flags));
                wrmsr(X2APIC_REG_ICR, sipi_icr);
                for _ in 0..30_000 {
                    core::hint::spin_loop();
                }
                core::arch::asm!("mfence", options(nostack, preserves_flags));
                wrmsr(X2APIC_REG_ICR, sipi_icr);
                return;
            }
        }
        // xAPIC fallback with ICR delivery-status wait
        for _ in 0..10_000 {
            if (lapic_read(LAPIC_REG_ICR_LO) & (1 << 12)) == 0 {
                break;
            }
            core::hint::spin_loop();
        }
        fence(Ordering::SeqCst);
        lapic_write(LAPIC_REG_ICR_HI, (dest_apic_id & 0xFF) << 24);
        lapic_write(LAPIC_REG_ICR_LO, (0b101u32 << 8) | (1 << 14));
        for _ in 0..80_000 {
            core::hint::spin_loop();
        }
        for _ in 0..10_000 {
            if (lapic_read(LAPIC_REG_ICR_LO) & (1 << 12)) == 0 {
                break;
            }
            core::hint::spin_loop();
        }
        lapic_write(LAPIC_REG_ICR_HI, (dest_apic_id & 0xFF) << 24);
        lapic_write(LAPIC_REG_ICR_LO, (0b110u32 << 8) | (sipi_page as u32));
        for _ in 0..30_000 {
            core::hint::spin_loop();
        }
        for _ in 0..10_000 {
            if (lapic_read(LAPIC_REG_ICR_LO) & (1 << 12)) == 0 {
                break;
            }
            core::hint::spin_loop();
        }
        lapic_write(LAPIC_REG_ICR_HI, (dest_apic_id & 0xFF) << 24);
        lapic_write(LAPIC_REG_ICR_LO, (0b110u32 << 8) | (sipi_page as u32));
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    let _ = (dest_apic_id, sipi_page);
}

static LAPIC_VIRT_BASE: AtomicU64 = AtomicU64::new(0);
static APIC_READY: AtomicBool = AtomicBool::new(false);
static LAPIC_2MS_INIT_COUNT: AtomicU32 = AtomicU32::new(DEFAULT_2MS_TICKS);

struct TlbShootdownSlot {
    lock: AtomicBool,
    target_cr3: AtomicU64,
    target_pcid: AtomicU16,
    target_vaddr: AtomicU64,
    expected_acks: AtomicU32,
    ack_count: AtomicU32,
    generation: AtomicU64,
}

impl TlbShootdownSlot {
    const fn new() -> Self {
        Self {
            lock: AtomicBool::new(false),
            target_cr3: AtomicU64::new(0),
            target_pcid: AtomicU16::new(0),
            target_vaddr: AtomicU64::new(0),
            expected_acks: AtomicU32::new(0),
            ack_count: AtomicU32::new(0),
            generation: AtomicU64::new(0),
        }
    }
}

static SHOOTDOWN_SLOT: TlbShootdownSlot = TlbShootdownSlot::new();

#[inline(always)]
pub fn apic_is_initialized() -> bool {
    APIC_READY.load(Ordering::Acquire)
}

#[inline(always)]
unsafe fn lapic_read(offset: usize) -> u32 {
    if X2APIC_ACTIVE.load(Ordering::Acquire) {
        #[cfg(all(target_arch = "x86_64", not(kani)))]
        unsafe {
            let cpuid1 = core::arch::x86_64::__cpuid(1);
            if (cpuid1.ecx & (1 << 21)) != 0 {
                let msr = X2APIC_MSR_BASE + ((offset >> 4) as u32);
                return rdmsr(msr) as u32;
            }
        }
        #[cfg(not(all(target_arch = "x86_64", not(kani))))]
        return 0;
    }
    let base = LAPIC_VIRT_BASE.load(Ordering::Acquire);
    if base == 0 {
        return 0;
    }
    unsafe { core::ptr::read_volatile((base + offset as u64) as *const u32) }
}

#[inline(always)]
unsafe fn lapic_write(offset: usize, val: u32) {
    if X2APIC_ACTIVE.load(Ordering::Acquire) {
        #[cfg(all(target_arch = "x86_64", not(kani)))]
        unsafe {
            let cpuid1 = core::arch::x86_64::__cpuid(1);
            if (cpuid1.ecx & (1 << 21)) != 0 {
                let msr = X2APIC_MSR_BASE + ((offset >> 4) as u32);
                wrmsr(msr, val as u64);
                return;
            }
        }
    }
    let base = LAPIC_VIRT_BASE.load(Ordering::Acquire);
    if base == 0 {
        return;
    }
    unsafe { core::ptr::write_volatile((base + offset as u64) as *mut u32, val) };
}

#[inline(always)]
pub fn current_lapic_id() -> u32 {
    if !apic_is_initialized() {
        return 0;
    }
    if X2APIC_ACTIVE.load(Ordering::Acquire) {
        #[cfg(all(target_arch = "x86_64", not(kani)))]
        unsafe {
            let cpuid1 = core::arch::x86_64::__cpuid(1);
            if (cpuid1.ecx & (1 << 21)) != 0 {
                return rdmsr(X2APIC_REG_ID) as u32;
            }
        }
    }
    unsafe { (lapic_read(LAPIC_REG_ID) >> 24) & 0xFF }
}

/// Returns `true` if the Local APIC In-Service Register (ISR) currently has `vector` set.
#[inline(always)]
pub fn is_lapic_in_service(vector: u8) -> bool {
    if !apic_is_initialized() {
        return false;
    }
    let reg_off = LAPIC_REG_ISR_BASE + ((vector as usize >> 5) * 0x10);
    let bit = 1u32 << (vector & 31);
    unsafe { (lapic_read(reg_off) & bit) != 0 }
}

#[inline(always)]
pub fn lapic_eoi() {
    if apic_is_initialized() {
        if X2APIC_ACTIVE.load(Ordering::Acquire) {
            #[cfg(all(target_arch = "x86_64", not(kani)))]
            unsafe {
                let cpuid1 = core::arch::x86_64::__cpuid(1);
                if (cpuid1.ecx & (1 << 21)) != 0 {
                    wrmsr(X2APIC_REG_EOI, 0);
                    return;
                }
            }
        }
        unsafe { lapic_write(LAPIC_REG_EOI, 0) };
    }
}

/// Calibrates the Local APIC timer using PIT Channel 2 (port 0x61/0x42/0x43) for ~10 ms
/// to derive a deterministic ~2 ms periodic quantum counter.
fn calibrate_lapic_timer_2ms() -> u32 {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        lapic_write(LAPIC_REG_LVT_TIMER, LAPIC_TIMER_MASKED | (LAPIC_TIMER_VECTOR as u32));
        lapic_write(LAPIC_REG_TIMER_DIV, LAPIC_DIV_BY_16);

        // Configure PIT Ch2 one-shot for ~10 ms (11932 ticks @ 1.193182 MHz)
        let mut gate = inb(0x61);
        gate = (gate & 0xFC) | 0x01; // Gate Ch2 high, speaker disabled
        outb(0x61, gate);
        outb(0x43, 0xB0); // Ch2, lobyte/hibyte, mode 0 (interrupt on terminal count)
        outb(0x42, (11932u16 & 0xFF) as u8);
        outb(0x42, (11932u16 >> 8) as u8);

        // Reset Ch2 gate low->high to latch reload cleanly
        outb(0x61, gate & !0x01);
        outb(0x61, gate | 0x01);

        lapic_write(LAPIC_REG_TIMER_INIT, 0xFFFF_FFFF);

        // Wait bounded cycles for PIT Ch2 OUT2 (bit 5 of port 0x61)
        let mut spins = 0u32;
        while (inb(0x61) & 0x20) == 0 {
            spins += 1;
            if spins >= 2_500_000 {
                break;
            }
            core::hint::spin_loop();
        }

        let remaining = lapic_read(LAPIC_REG_TIMER_CUR);
        lapic_write(LAPIC_REG_TIMER_INIT, 0);

        if spins < 2_500_000 && remaining < 0xFFFF_FFFF {
            let ticks_10ms = 0xFFFF_FFFFu32.saturating_sub(remaining);
            let ticks_2ms = ticks_10ms / 5;
            return ticks_2ms.clamp(10_000, 2_000_000);
        }
    }
    DEFAULT_2MS_TICKS
}

/// Configures Local APIC SVR, TPR, and ~2 ms periodic timer on the calling CPU core.
pub fn enable_lapic_on_core() {
    if !apic_is_initialized() {
        return;
    }
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        let cpuid1 = core::arch::x86_64::__cpuid(1);
        let has_x2apic = (cpuid1.ecx & (1 << 21)) != 0;
        let is_x2apic = X2APIC_ACTIVE.load(Ordering::Acquire) && has_x2apic;

        let mut base_msr = rdmsr(IA32_APIC_BASE_MSR);
        if is_x2apic {
            base_msr |= APIC_BASE_ENABLE | APIC_BASE_EXTD;
        } else {
            base_msr = (base_msr & !APIC_BASE_EXTD) | APIC_BASE_ENABLE;
        }
        wrmsr(IA32_APIC_BASE_MSR, base_msr);

        lapic_write(LAPIC_REG_TPR, 0);
        lapic_write(LAPIC_REG_ESR, 0);
        lapic_write(LAPIC_REG_SVR, 0x100 | (LAPIC_SPURIOUS_VECTOR as u32));
        lapic_write(LAPIC_REG_TIMER_DIV, LAPIC_DIV_BY_16);
        lapic_write(
            LAPIC_REG_LVT_TIMER,
            LAPIC_TIMER_PERIODIC | (LAPIC_TIMER_VECTOR as u32),
        );
        lapic_write(
            LAPIC_REG_TIMER_INIT,
            LAPIC_2MS_INIT_COUNT.load(Ordering::Acquire),
        );
    }
}

/// Initializes the BSP Local APIC MMIO mapping, calibrates the ~2 ms preemption timer,
/// masks legacy 8259A PIC IRQ0 so vector `0x20` belongs exclusively to LAPIC timers,
/// and starts the BSP periodic timer.
pub fn init_bsp_apic() -> u32 {
    let mut lapic_phys = 0xFEE0_0000u64;
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        let (x2apic, _, _) = detect_x2apic_and_tsc_deadline();
        let mut msr = rdmsr(IA32_APIC_BASE_MSR);
        if x2apic {
            msr |= APIC_BASE_ENABLE | APIC_BASE_EXTD;
            X2APIC_ACTIVE.store(true, Ordering::Release);
        } else {
            msr = (msr & !APIC_BASE_EXTD) | APIC_BASE_ENABLE;
            let detected = msr & APIC_BASE_ADDR_MASK;
            if detected != 0 {
                lapic_phys = detected;
            }
        }
        wrmsr(IA32_APIC_BASE_MSR, msr);
    }

    let virt = hhdm_offset().saturating_add(lapic_phys);
    let kspace = AddressSpace::kernel_active();
    if kspace.translate(virt).is_none() {
        let _ = kspace.map_4k(
            virt,
            lapic_phys,
            FLAG_PRESENT | FLAG_WRITABLE | FLAG_CACHE_DISABLE | FLAG_NO_EXECUTE,
        );
    }

    LAPIC_VIRT_BASE.store(virt, Ordering::Release);
    APIC_READY.store(true, Ordering::Release);

    let ticks_2ms = calibrate_lapic_timer_2ms();
    LAPIC_2MS_INIT_COUNT.store(ticks_2ms, Ordering::Release);

    // Mask legacy PIT IRQ0 on master 8259A PIC (keep IRQ1 keyboard + IRQ2 cascade unmasked).
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        let mask = inb(0x21);
        outb(0x21, mask | 0x01);
    }

    enable_lapic_on_core();
    ticks_2ms
}

/// Sends a fixed hardware IPI with `vector` to `dest_apic_id`.
pub fn send_ipi(dest_apic_id: u32, vector: u8) {
    if !apic_is_initialized() {
        return;
    }
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        if X2APIC_ACTIVE.load(Ordering::Acquire) {
            let cpuid1 = core::arch::x86_64::__cpuid(1);
            if (cpuid1.ecx & (1 << 21)) != 0 {
                let icr_val = ((dest_apic_id as u64) << 32) | (1u64 << 14) | (vector as u64);
                wrmsr(X2APIC_REG_ICR, icr_val);
                return;
            }
        }
        // Wait briefly for any prior ICR delivery in flight
        for _ in 0..10_000 {
            if (lapic_read(LAPIC_REG_ICR_LO) & (1 << 12)) == 0 {
                break;
            }
            core::hint::spin_loop();
        }
        fence(Ordering::SeqCst);
        lapic_write(LAPIC_REG_ICR_HI, (dest_apic_id & 0xFF) << 24);
        // Delivery Mode = 000 (Fixed), Level = 1 (Assert), Trigger = 0 (Edge)
        lapic_write(LAPIC_REG_ICR_LO, (1 << 14) | (vector as u32));
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    let _ = (dest_apic_id, vector);
}

#[inline(always)]
pub fn arm_chronopulse_deadline(delta_cycles: u64) {
    if TSC_DEADLINE_ACTIVE.load(Ordering::Acquire) {
        #[cfg(all(target_arch = "x86_64", not(kani)))]
        unsafe {
            let cpuid1 = core::arch::x86_64::__cpuid(1);
            if (cpuid1.ecx & (1 << 24)) != 0 {
                let mut lo: u32;
                let mut hi: u32;
                core::arch::asm!("rdtsc", out("eax") lo, out("edx") hi, options(nomem, nostack, preserves_flags));
                let current_tsc = ((hi as u64) << 32) | (lo as u64);
                wrmsr(IA32_TSC_DEADLINE_MSR, current_tsc.wrapping_add(delta_cycles));
            }
        }
    }
}

/// Executes any pending TLB shootdown invalidation queued for the calling core and
/// increments the atomic acknowledgement counter.
///
/// Safe to invoke from IPI `0xF0` ISR, LAPIC timer ISR, or inside `IF=0` spinlocks.
#[inline]
pub fn process_local_tlb_shootdown() {
    let cpu = crate::arch::smp::current_cpu();
    if !cpu.tlb_flush_pending.swap(false, Ordering::AcqRel) {
        return;
    }

    let cr3 = SHOOTDOWN_SLOT.target_cr3.load(Ordering::Acquire);
    let pcid = SHOOTDOWN_SLOT.target_pcid.load(Ordering::Acquire);
    let vaddr = SHOOTDOWN_SLOT.target_vaddr.load(Ordering::Acquire);

    if vaddr == u64::MAX {
        if pcid != 0 && pcid_is_active() {
            invpcid_single_context(pcid);
        } else {
            let active = read_cr3();
            let target_base = cr3 & 0x000F_FFFF_FFFF_F000;
            if target_base == 0 || active == target_base {
                flush_tlb_all();
            }
        }
    } else if pcid != 0 && pcid_is_active() {
        invpcid_single_addr(pcid, vaddr);
    } else {
        let active = read_cr3();
        let target_base = cr3 & 0x000F_FFFF_FFFF_F000;
        if target_base == 0 || active == target_base {
            invlpg(vaddr);
        }
    }

    cpu.shootdown_ack_count.fetch_add(1, Ordering::Relaxed);
    SHOOTDOWN_SLOT.ack_count.fetch_add(1, Ordering::AcqRel);
}

/// Broadcasts a hardware IPI TLB shootdown (`0xF0`) for `(target_cr3, target_pcid, target_vaddr)`
/// to all other online cores and waits for their atomic acknowledgement counters.
pub fn broadcast_tlb_shootdown(target_cr3: u64, target_pcid: u16, target_vaddr: u64) {
    if !apic_is_initialized() || crate::arch::smp::online_cpu_count() <= 1 {
        return;
    }

    // Acquire shootdown serializer while servicing any incoming remote shootdown to avoid deadlocks.
    while SHOOTDOWN_SLOT
        .lock
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        process_local_tlb_shootdown();
        core::hint::spin_loop();
    }

    let my_cpu = crate::arch::smp::current_cpu_id() as usize;
    let total = crate::arch::smp::total_cpu_count().min(crate::arch::smp::MAX_CPUS);

    SHOOTDOWN_SLOT.target_cr3.store(target_cr3, Ordering::Release);
    SHOOTDOWN_SLOT.target_pcid.store(target_pcid, Ordering::Release);
    SHOOTDOWN_SLOT.target_vaddr.store(target_vaddr, Ordering::Release);
    SHOOTDOWN_SLOT.ack_count.store(0, Ordering::Release);
    SHOOTDOWN_SLOT.generation.fetch_add(1, Ordering::AcqRel);

    let mut expected = 0u32;
    let mut target_apics = [0u32; crate::arch::smp::MAX_CPUS];
    for idx in 0..total {
        if idx == my_cpu {
            continue;
        }
        if let Some(lapic_id) = crate::arch::smp::mark_peer_tlb_flush_if_online(idx) {
            target_apics[expected as usize] = lapic_id;
            expected += 1;
        }
    }

    SHOOTDOWN_SLOT.expected_acks.store(expected, Ordering::Release);
    fence(Ordering::SeqCst);

    for i in 0..(expected as usize) {
        send_ipi(target_apics[i], IPI_TLB_SHOOTDOWN_VECTOR);
    }

    // Bounded wait on atomic acknowledgement counter
    if expected > 0 {
        for _ in 0..1_000_000 {
            if SHOOTDOWN_SLOT.ack_count.load(Ordering::Acquire) >= expected {
                break;
            }
            core::hint::spin_loop();
        }
    }

    SHOOTDOWN_SLOT.lock.store(false, Ordering::Release);
}

pub fn shootdown_generation() -> u64 {
    SHOOTDOWN_SLOT.generation.load(Ordering::Acquire)
}

#[inline(always)]
unsafe fn ioapic_read(base_virt: u64, reg: u32) -> u32 {
    unsafe {
        core::ptr::write_volatile(base_virt as *mut u32, reg);
        core::ptr::read_volatile((base_virt + 0x10) as *const u32)
    }
}

#[inline(always)]
unsafe fn ioapic_write(base_virt: u64, reg: u32, val: u32) {
    unsafe {
        core::ptr::write_volatile(base_virt as *mut u32, reg);
        core::ptr::write_volatile((base_virt + 0x10) as *mut u32, val);
    }
}

/// Programs an I/O APIC redirection table entry (`irq_pin`) to deliver `vector`
/// directly to `target_lapic_id` (xAPIC physical destination mode).
pub fn program_ioapic_route(
    irq_pin: u8,
    vector: u8,
    target_lapic_id: u32,
    level_triggered: bool,
) -> bool {
    if irq_pin >= 24 {
        return false;
    }
    let virt = hhdm_offset().saturating_add(IOAPIC_DEFAULT_PHYS);
    let kspace = AddressSpace::kernel_active();
    if kspace.translate(virt).is_none()
        && kspace
            .map_4k(
                virt,
                IOAPIC_DEFAULT_PHYS,
                FLAG_PRESENT | FLAG_WRITABLE | FLAG_CACHE_DISABLE | FLAG_NO_EXECUTE,
            )
            .is_err()
    {
        return false;
    }

    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        let ver = ioapic_read(virt, 0x01);
        let max_redir = ((ver >> 16) & 0xFF) as u8;
        if ver != 0xFFFF_FFFF && irq_pin > max_redir {
            return false;
        }
        let reg_lo = 0x10u32 + (irq_pin as u32) * 2;
        let reg_hi = reg_lo + 1;
        // Write high destination dword before unmasking low dword
        ioapic_write(virt, reg_hi, (target_lapic_id & 0xFF) << 24);
        let mut lo = vector as u32; // Delivery Mode = 000 (Fixed), Dest Mode = 0 (Physical)
        if level_triggered {
            // Active-Low (bit 13) + Level-Triggered (bit 15) for PCI INTx lines
            lo |= (1 << 13) | (1 << 15);
        }
        ioapic_write(virt, reg_lo, lo);
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    let _ = (vector, target_lapic_id, level_triggered);

    true
}

#[inline]
fn resolve_target_lapic(target_core: u32) -> (u32, u32) {
    if let Some(cpu) = crate::arch::smp::cpu_local(target_core as usize) {
        if cpu.online.load(Ordering::Acquire) {
            return (cpu.cpu_id, cpu.lapic_id);
        }
    }
    (0, current_lapic_id())
}

/// Configures per-core hardware interrupt routing for a PCIe device (`dev`):
/// 1. Prefers PCIe **MSI-X** (Cap ID `0x11`), programming Entry 0 with LAPIC MMIO message address
///    targeting `target_core`'s `lapic_id` and `vector`, and disabling legacy PCI INTx.
/// 2. Falls back to PCI **MSI** (Cap ID `0x05`, 32-bit or 64-bit) if MSI-X is absent.
/// 3. Falls back to **I/O APIC** routing on `PCI_INTERRUPT_LINE` for QEMU `-machine pc` legacy devices.
pub fn route_pci_device_irq(
    dev: &PciDeviceInfo,
    vector: u8,
    target_core: u32,
) -> Option<PciIrqRoute> {
    let ecam = if dev.ecam_base_phys != 0 {
        Some(dev.ecam_base_phys)
    } else {
        None
    };
    let (eff_core, lapic_id) = resolve_target_lapic(target_core);
    let msg_addr_lo: u32 = 0xFEE0_0000 | ((lapic_id & 0xFF) << 12);
    let msg_data: u32 = vector as u32;

    // 1. Try MSI-X (Capability ID 0x11)
    if let Some(cap) = find_pci_capability(dev, PCI_CAP_ID_MSIX) {
        let ctrl = config_read16(ecam, dev.bus, dev.device, dev.function, (cap as u16) + 2);
        let table_desc = config_read32(ecam, dev.bus, dev.device, dev.function, (cap as u16) + 4);
        let bir = (table_desc & 0x07) as u8;
        let table_off = (table_desc & !0x07) as u64;
        if let Some(bar_phys) = pci_bar_mmio_phys(dev, bir) {
            let entry_phys = bar_phys.saturating_add(table_off);
            let page_phys = entry_phys & !0xFFF;
            let page_off = entry_phys & 0xFFF;
            let page_virt = hhdm_offset().saturating_add(page_phys);
            let kspace = AddressSpace::kernel_active();
            let mapped = kspace.translate(page_virt).is_some()
                || kspace
                    .map_4k(
                        page_virt,
                        page_phys,
                        FLAG_PRESENT | FLAG_WRITABLE | FLAG_CACHE_DISABLE | FLAG_NO_EXECUTE,
                    )
                    .is_ok();
            if mapped {
                // Mask all MSI-X vectors while programming Entry 0
                config_write16(ecam, dev.bus, dev.device, dev.function, (cap as u16) + 2, ctrl | (1 << 14));
                #[cfg(all(target_arch = "x86_64", not(kani)))]
                unsafe {
                    let entry_va = page_virt + page_off;
                    core::ptr::write_volatile(entry_va as *mut u32, msg_addr_lo);
                    core::ptr::write_volatile((entry_va + 4) as *mut u32, 0);
                    core::ptr::write_volatile((entry_va + 8) as *mut u32, msg_data);
                    let vec_ctrl = core::ptr::read_volatile((entry_va + 12) as *const u32);
                    core::ptr::write_volatile((entry_va + 12) as *mut u32, vec_ctrl & !1);
                }
                #[cfg(not(all(target_arch = "x86_64", not(kani))))]
                let _ = page_off;

                disable_pci_intx(dev);
                // Set MSI-X Enable (bit 15), clear Function Mask (bit 14)
                let new_ctrl = (ctrl & !(1 << 14)) | (1 << 15);
                config_write16(ecam, dev.bus, dev.device, dev.function, (cap as u16) + 2, new_ctrl);
                return Some(PciIrqRoute {
                    mode: IrqRouteMode::Msix,
                    vector,
                    target_core: eff_core,
                    lapic_id,
                    legacy_irq: 0,
                    cap_offset: cap,
                });
            }
        }
    }

    // 2. Try MSI (Capability ID 0x05)
    if let Some(cap) = find_pci_capability(dev, PCI_CAP_ID_MSI) {
        let ctrl = config_read16(ecam, dev.bus, dev.device, dev.function, (cap as u16) + 2);
        let is_64bit = (ctrl & (1 << 7)) != 0;
        config_write32(ecam, dev.bus, dev.device, dev.function, (cap as u16) + 4, msg_addr_lo);
        if is_64bit {
            config_write32(ecam, dev.bus, dev.device, dev.function, (cap as u16) + 8, 0);
            config_write16(
                ecam,
                dev.bus,
                dev.device,
                dev.function,
                (cap as u16) + 12,
                (msg_data & 0xFFFF) as u16,
            );
        } else {
            config_write16(
                ecam,
                dev.bus,
                dev.device,
                dev.function,
                (cap as u16) + 8,
                (msg_data & 0xFFFF) as u16,
            );
        }
        disable_pci_intx(dev);
        // Enable MSI (bit 0), set Multiple Message Enable [6:4] = 000 (1 vector)
        let new_ctrl = (ctrl & !(0x07 << 4)) | 0x01;
        config_write16(ecam, dev.bus, dev.device, dev.function, (cap as u16) + 2, new_ctrl);
        return Some(PciIrqRoute {
            mode: IrqRouteMode::Msi,
            vector,
            target_core: eff_core,
            lapic_id,
            legacy_irq: 0,
            cap_offset: cap,
        });
    }

    // 3. Fallback to I/O APIC legacy PCI INTx routing
    let line = pci_interrupt_line(dev);
    if line < 24 && program_ioapic_route(line, vector, lapic_id, true) {
        return Some(PciIrqRoute {
            mode: IrqRouteMode::LegacyIoapic,
            vector,
            target_core: eff_core,
            lapic_id,
            legacy_irq: line,
            cap_offset: 0,
        });
    }

    None
}

