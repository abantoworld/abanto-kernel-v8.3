//! Ring-0 Sovereign Hardware Inventory & Self-Healing Domain Watchdog (`#![no_std]`, zero-heap)
//!
//! Tracks strictly bare-metal hardware resources (CPUs, DRAM/CXL spans, PCIe functions,
//! IOMMU units, scanout surface) and performs deterministic watchdog sweeps triggered
//! by the TSC-Deadline `ChronoPulse` ISR to reclaim stalled conduits and restart faulted
//! Ring-3 `.adm`/`.aep` domains without halting the nucleus.

use abanto_abi::boot_handoff::{BootTopologyMode, ScanoutSurface};
use abanto_abi::sovereign_call::KernelVerdict;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

pub const MAX_INVENTORY_DEVICES: usize = 64;
pub const MAX_WATCHDOG_DOMAINS: usize = 64;
pub const WATCHDOG_STALL_CYCLES: u64 = 500_000_000;

#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct DeviceRecord {
    pub active: bool,
    pub claimed_by_domain: u64,
    pub bus: u8,
    pub device: u8,
    pub function: u8,
    pub class_code: u8,
    pub subclass: u8,
    pub prog_if: u8,
    pub vendor_id: u16,
    pub device_id: u16,
    pub bar0_phys: u64,
    pub ecam_phys: u64,
}

impl DeviceRecord {
    pub const EMPTY: Self = Self {
        active: false,
        claimed_by_domain: 0,
        bus: 0,
        device: 0,
        function: 0,
        class_code: 0,
        subclass: 0,
        prog_if: 0,
        vendor_id: 0,
        device_id: 0,
        bar0_phys: 0,
        ecam_phys: 0,
    };

    #[inline]
    pub const fn bdf_packed(&self) -> u32 {
        ((self.bus as u32) << 8) | ((self.device as u32) << 3) | (self.function as u32)
    }
}

/// Immutable-by-policy Ring-0 hardware inventory snapshot shared via `AbInventoryQuery`.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct HardwareInventory {
    pub topology: BootTopologyMode,
    pub total_dram_bytes: u64,
    pub total_cxl_bytes: u64,
    pub acpi_rsdp_phys: u64,
    pub online_cores: u32,
    pub numa_nodes: u32,
    pub iommu_units: u32,
    pub device_count: u32,
    pub scanout: ScanoutSurface,
    pub devices: [DeviceRecord; MAX_INVENTORY_DEVICES],
}

impl HardwareInventory {
    pub const fn empty() -> Self {
        Self {
            topology: BootTopologyMode::PureHybridMultiDomain,
            total_dram_bytes: 0,
            total_cxl_bytes: 0,
            acpi_rsdp_phys: 0,
            online_cores: 1,
            numa_nodes: 1,
            iommu_units: 0,
            device_count: 0,
            scanout: ScanoutSurface::EMPTY,
            devices: [DeviceRecord::EMPTY; MAX_INVENTORY_DEVICES],
        }
    }

    pub fn push_device(&mut self, rec: DeviceRecord) -> KernelVerdict {
        let idx = self.device_count as usize;
        if idx >= MAX_INVENTORY_DEVICES {
            return KernelVerdict::ResourceUnavailable;
        }
        self.devices[idx] = rec;
        self.device_count += 1;
        KernelVerdict::AkbOk
    }

    pub fn claim_device(&mut self, bdf_packed: u32, domain_id: u64) -> KernelVerdict {
        if domain_id == 0 {
            return KernelVerdict::CapSealMismatch;
        }
        let n = (self.device_count as usize).min(MAX_INVENTORY_DEVICES);
        for i in 0..n {
            if self.devices[i].active && self.devices[i].bdf_packed() == bdf_packed {
                if self.devices[i].claimed_by_domain != 0
                    && self.devices[i].claimed_by_domain != domain_id
                {
                    return KernelVerdict::ResourceUnavailable;
                }
                self.devices[i].claimed_by_domain = domain_id;
                return KernelVerdict::AkbOk;
            }
        }
        KernelVerdict::ResourceUnavailable
    }

    pub fn release_domain_claims(&mut self, domain_id: u64) -> usize {
        let n = (self.device_count as usize).min(MAX_INVENTORY_DEVICES);
        let mut released = 0usize;
        for i in 0..n {
            if self.devices[i].claimed_by_domain == domain_id {
                self.devices[i].claimed_by_domain = 0;
                released += 1;
            }
        }
        released
    }
}

struct InventoryCell {
    lock: AtomicBool,
    inner: UnsafeCell<HardwareInventory>,
}

unsafe impl Sync for InventoryCell {}

impl InventoryCell {
    const fn new() -> Self {
        Self {
            lock: AtomicBool::new(false),
            inner: UnsafeCell::new(HardwareInventory::empty()),
        }
    }

    #[inline]
    fn with_lock<R>(&self, f: impl FnOnce(&mut HardwareInventory) -> R) -> R {
        while self
            .lock
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            crate::arch::apic::process_local_tlb_shootdown();
            core::hint::spin_loop();
        }
        let res = unsafe { f(&mut *self.inner.get()) };
        self.lock.store(false, Ordering::Release);
        res
    }
}

static INVENTORY: InventoryCell = InventoryCell::new();

pub fn inventory_update(f: impl FnOnce(&mut HardwareInventory)) {
    INVENTORY.with_lock(f);
}

pub fn inventory_snapshot() -> HardwareInventory {
    INVENTORY.with_lock(|inv| *inv)
}

pub fn inventory_claim_device(bdf_packed: u32, domain_id: u64) -> KernelVerdict {
    INVENTORY.with_lock(|inv| inv.claim_device(bdf_packed, domain_id))
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
#[repr(u8)]
pub enum WatchdogHealth {
    Inactive = 0,
    Healthy = 1,
    Faulted = 2,
    Quarantined = 3,
    RestartPending = 4,
}

#[derive(Copy, Clone)]
pub struct WatchdogDomainSlot {
    pub domain_id: u64,
    pub restart_entry_rip: u64,
    pub restart_stack_top: u64,
    pub last_heartbeat_tsc: u64,
    pub restart_count: u32,
    pub health: WatchdogHealth,
    pub auto_restart: bool,
}

impl WatchdogDomainSlot {
    pub const EMPTY: Self = Self {
        domain_id: 0,
        restart_entry_rip: 0,
        restart_stack_top: 0,
        last_heartbeat_tsc: 0,
        restart_count: 0,
        health: WatchdogHealth::Inactive,
        auto_restart: false,
    };
}

#[derive(Copy, Clone, Default, Debug)]
pub struct WatchdogReport {
    pub swept_slots: u32,
    pub reclaimed_grants: u32,
    pub reclaimed_conduits: u32,
    pub released_devices: u32,
    pub restarted_domains: u32,
    pub quarantined_domains: u32,
}

struct WatchdogTable {
    slots: [WatchdogDomainSlot; MAX_WATCHDOG_DOMAINS],
    sweep_count: u64,
    total_restarts: u64,
}

impl WatchdogTable {
    const fn new() -> Self {
        Self {
            slots: [WatchdogDomainSlot::EMPTY; MAX_WATCHDOG_DOMAINS],
            sweep_count: 0,
            total_restarts: 0,
        }
    }
}

struct WatchdogCell {
    lock: AtomicBool,
    inner: UnsafeCell<WatchdogTable>,
}

unsafe impl Sync for WatchdogCell {}

impl WatchdogCell {
    const fn new() -> Self {
        Self {
            lock: AtomicBool::new(false),
            inner: UnsafeCell::new(WatchdogTable::new()),
        }
    }

    #[inline]
    fn with_lock<R>(&self, f: impl FnOnce(&mut WatchdogTable) -> R) -> R {
        while self
            .lock
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        let res = unsafe { f(&mut *self.inner.get()) };
        self.lock.store(false, Ordering::Release);
        res
    }
}

static WATCHDOG: WatchdogCell = WatchdogCell::new();
static WATCHDOG_SWEEP_SEQ: AtomicU64 = AtomicU64::new(0);

#[inline(always)]
fn sample_tsc() -> u64 {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        let lo: u32;
        let hi: u32;
        core::arch::asm!("rdtsc", out("eax") lo, out("edx") hi, options(nomem, nostack, preserves_flags));
        ((hi as u64) << 32) | (lo as u64)
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    {
        WATCHDOG_SWEEP_SEQ.load(Ordering::Relaxed)
    }
}

pub fn watchdog_register_domain(
    domain_id: u64,
    restart_entry_rip: u64,
    restart_stack_top: u64,
    auto_restart: bool,
) {
    let slot_idx = (domain_id as usize) & (MAX_WATCHDOG_DOMAINS - 1);
    let now = sample_tsc();
    WATCHDOG.with_lock(|t| {
        t.slots[slot_idx] = WatchdogDomainSlot {
            domain_id,
            restart_entry_rip,
            restart_stack_top,
            last_heartbeat_tsc: now,
            restart_count: 0,
            health: WatchdogHealth::Healthy,
            auto_restart,
        };
    });
}

pub fn watchdog_heartbeat(domain_id: u64) {
    let slot_idx = (domain_id as usize) & (MAX_WATCHDOG_DOMAINS - 1);
    let now = sample_tsc();
    WATCHDOG.with_lock(|t| {
        let s = &mut t.slots[slot_idx];
        if s.domain_id == domain_id && s.health == WatchdogHealth::Healthy {
            s.last_heartbeat_tsc = now;
        }
    });
}

pub fn watchdog_mark_faulted(domain_id: u64, quarantine: bool) {
    let slot_idx = (domain_id as usize) & (MAX_WATCHDOG_DOMAINS - 1);
    WATCHDOG.with_lock(|t| {
        let s = &mut t.slots[slot_idx];
        if s.domain_id == domain_id && s.health != WatchdogHealth::Inactive {
            s.health = if quarantine {
                WatchdogHealth::Quarantined
            } else {
                WatchdogHealth::Faulted
            };
        }
    });
}

/// Deterministic self-healing watchdog sweep triggered by the TSC-Deadline `ChronoPulse` ISR.
///
/// Reclaims all grants, conduits, and claimed PCIe devices from faulted, quarantined, or
/// stalled Ring-3 domains, and queues healthy restart attempts without panicking Ring-0.
pub fn akb_watchdog_sweep(now_tsc: u64) -> WatchdogReport {
    let mut report = WatchdogReport::default();
    let seq = WATCHDOG_SWEEP_SEQ.fetch_add(1, Ordering::AcqRel).wrapping_add(1);
    let effective_now = if now_tsc == 0 { sample_tsc() } else { now_tsc };

    let mut reclaim_ids = [0u64; MAX_WATCHDOG_DOMAINS];
    let mut restart_ids = [0u64; MAX_WATCHDOG_DOMAINS];
    let mut reclaim_len = 0usize;
    let mut restart_len = 0usize;

    WATCHDOG.with_lock(|t| {
        t.sweep_count = seq;
        for i in 0..MAX_WATCHDOG_DOMAINS {
            let s = &mut t.slots[i];
            if s.health == WatchdogHealth::Inactive || s.domain_id == 0 {
                continue;
            }
            report.swept_slots += 1;

            let stalled = s.health == WatchdogHealth::Healthy
                && s.last_heartbeat_tsc != 0
                && effective_now.saturating_sub(s.last_heartbeat_tsc) > WATCHDOG_STALL_CYCLES;

            if stalled || s.health == WatchdogHealth::Faulted {
                reclaim_ids[reclaim_len] = s.domain_id;
                reclaim_len += 1;
                if s.auto_restart && s.restart_entry_rip != 0 && s.restart_count < 8 {
                    s.health = WatchdogHealth::RestartPending;
                    s.restart_count = s.restart_count.saturating_add(1);
                    s.last_heartbeat_tsc = effective_now;
                    t.total_restarts = t.total_restarts.saturating_add(1);
                    restart_ids[restart_len] = s.domain_id;
                    restart_len += 1;
                } else {
                    s.health = WatchdogHealth::Quarantined;
                    report.quarantined_domains += 1;
                }
            } else if s.health == WatchdogHealth::Quarantined {
                reclaim_ids[reclaim_len] = s.domain_id;
                reclaim_len += 1;
                report.quarantined_domains += 1;
            }
        }
    });

    for i in 0..reclaim_len {
        let dom_id = reclaim_ids[i];
        report.reclaimed_grants = report
            .reclaimed_grants
            .saturating_add(crate::proc::grant_revoke_all_for_domain(dom_id) as u32);
        report.reclaimed_conduits = report
            .reclaimed_conduits
            .saturating_add(crate::proc::doorbell_revoke_for_domain(dom_id) as u32);
        report.released_devices = report
            .released_devices
            .saturating_add(INVENTORY.with_lock(|inv| inv.release_domain_claims(dom_id)) as u32);
    }

    for i in 0..restart_len {
        let dom_id = restart_ids[i];
        let slot_idx = (dom_id as usize) & (MAX_WATCHDOG_DOMAINS - 1);
        WATCHDOG.with_lock(|t| {
            let s = &mut t.slots[slot_idx];
            if s.domain_id == dom_id && s.health == WatchdogHealth::RestartPending {
                s.health = WatchdogHealth::Healthy;
                s.last_heartbeat_tsc = effective_now;
            }
        });
        let _ = crate::arch::smp::enqueue_on_core((dom_id as usize) % 4, dom_id as u32);
        report.restarted_domains += 1;
    }

    report
}
