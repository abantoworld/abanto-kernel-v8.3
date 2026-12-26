//! Abanto 3-Epoch Quiescent Reclamation Engine & Async Telemetry

use core::sync::atomic::{AtomicU64, AtomicU32, Ordering};

pub const RETIRED_SLOTS_MAX: usize = 128;
pub const TELEMETRY_RING_SIZE: usize = 64;

#[repr(C)]
#[derive(Copy, Clone)]
pub struct KernelTelemetryFrame {
    pub timestamp_tsc: u64,
    pub active_domains: u32,
    pub global_epoch: u64,
    pub frame_cache_free: u32,
    pub iommu_active: u8,
    pub x2apic_active: u8,
    pub _reserved: [u8; 6],
}

impl KernelTelemetryFrame {
    pub const fn empty() -> Self {
        Self {
            timestamp_tsc: 0,
            active_domains: 0,
            global_epoch: 0,
            frame_cache_free: 0,
            iommu_active: 0,
            x2apic_active: 0,
            _reserved: [0; 6],
        }
    }
}

pub static GLOBAL_EPOCH: AtomicU64 = AtomicU64::new(1);
pub static TELEMETRY_HEAD: AtomicU64 = AtomicU64::new(0);
pub static TELEMETRY_TAIL: AtomicU64 = AtomicU64::new(0);
pub static mut TELEMETRY_RING: [KernelTelemetryFrame; TELEMETRY_RING_SIZE] = [KernelTelemetryFrame::empty(); TELEMETRY_RING_SIZE];

#[derive(Copy, Clone)]
pub struct RetiredSlot {
    pub epoch: u64,
    pub target_id: u64,
    pub slot_type: u8, // 1 = Domain, 2 = Grant, 3 = Driver
    pub active: u8,
}

impl RetiredSlot {
    pub const fn empty() -> Self {
        Self {
            epoch: 0,
            target_id: 0,
            slot_type: 0,
            active: 0,
        }
    }
}

pub static mut RETIRED_RING: [RetiredSlot; RETIRED_SLOTS_MAX] = [RetiredSlot::empty(); RETIRED_SLOTS_MAX];
pub static RETIRED_COUNT: AtomicU32 = AtomicU32::new(0);

pub fn init_epoch_engine() {
    GLOBAL_EPOCH.store(1, Ordering::SeqCst);
    crate::arch::serial::write_bytes(b"[EPOCH] 3-Epoch Quiescent Reclamation online\n");
}

pub fn current_epoch() -> u64 {
    GLOBAL_EPOCH.load(Ordering::Acquire)
}

pub fn advance_epoch() -> u64 {
    let new_epoch = GLOBAL_EPOCH.fetch_add(1, Ordering::SeqCst) + 1;
    // Reclaim slots where retired_epoch + 2 <= new_epoch
    unsafe {
        for i in 0..RETIRED_SLOTS_MAX {
            if RETIRED_RING[i].active != 0 && RETIRED_RING[i].epoch + 2 <= new_epoch {
                RETIRED_RING[i].active = 0;
                RETIRED_RING[i].target_id = 0;
            }
        }
    }
    new_epoch
}

pub fn retire_slot_entry(target_id: u64, slot_type: u8) {
    let ep = current_epoch();
    unsafe {
        for i in 0..RETIRED_SLOTS_MAX {
            if RETIRED_RING[i].active == 0 {
                RETIRED_RING[i] = RetiredSlot {
                    epoch: ep,
                    target_id,
                    slot_type,
                    active: 1,
                };
                RETIRED_COUNT.fetch_add(1, Ordering::Relaxed);
                break;
            }
        }
    }
}

pub fn push_telemetry(frame: KernelTelemetryFrame) {
    let tail = TELEMETRY_TAIL.load(Ordering::Relaxed);
    let next_tail = (tail + 1) % (TELEMETRY_RING_SIZE as u64);
    let head = TELEMETRY_HEAD.load(Ordering::Acquire);
    if next_tail != head {
        unsafe {
            TELEMETRY_RING[tail as usize] = frame;
        }
        TELEMETRY_TAIL.store(next_tail, Ordering::Release);
    }
}
