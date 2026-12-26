//! Tier 5 Deterministic Flight Recorder (`#![no_std]`, zero-heap).
//!
//! Per-core lock-free ring buffer (`FlightEventRing`, 256 entries per core)
//! recording `(tsc, core_id, vector_or_irq, arg0, verdict)` across traps,
//! IRQs, and `SovereignCall` dispatches with zero locks or heap allocations.

use crate::arch::smp::MAX_CPUS;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

pub const FLIGHT_RING_ENTRIES: usize = 256;

pub const FLIGHT_KIND_NONE: u8 = 0;
pub const FLIGHT_KIND_TRAP: u8 = 1;
pub const FLIGHT_KIND_IRQ: u8 = 2;
pub const FLIGHT_KIND_CALL: u8 = 3;

#[repr(C)]
#[derive(Copy, Clone)]
pub struct FlightEvent {
    pub tsc: u64,
    pub arg0: u64,
    pub verdict: i64,
    pub core_id: u16,
    pub vector_or_irq: u16,
    pub kind: u8,
    pub _reserved: [u8; 3],
}

impl FlightEvent {
    pub const EMPTY: Self = Self {
        tsc: 0,
        arg0: 0,
        verdict: 0,
        core_id: 0,
        vector_or_irq: 0,
        kind: FLIGHT_KIND_NONE,
        _reserved: [0u8; 3],
    };
}

#[repr(C, align(64))]
pub struct FlightEventRing {
    pub cursor: AtomicUsize,
    pub total_recorded: AtomicU64,
    pub entries: UnsafeCell<[FlightEvent; FLIGHT_RING_ENTRIES]>,
}

unsafe impl Sync for FlightEventRing {}

impl FlightEventRing {
    pub const fn new() -> Self {
        Self {
            cursor: AtomicUsize::new(0),
            total_recorded: AtomicU64::new(0),
            entries: UnsafeCell::new([FlightEvent::EMPTY; FLIGHT_RING_ENTRIES]),
        }
    }

    #[inline(always)]
    pub fn push(&self, ev: FlightEvent) {
        let slot = self.cursor.fetch_add(1, Ordering::Relaxed) & (FLIGHT_RING_ENTRIES - 1);
        unsafe {
            let arr = &mut *self.entries.get();
            arr[slot] = ev;
        }
        self.total_recorded.fetch_add(1, Ordering::Release);
    }

    pub fn snapshot_recent(&self, out: &mut [FlightEvent]) -> usize {
        if out.is_empty() {
            return 0;
        }
        let total = self.total_recorded.load(Ordering::Acquire) as usize;
        let available = total.min(FLIGHT_RING_ENTRIES).min(out.len());
        let head = self.cursor.load(Ordering::Relaxed);
        unsafe {
            let arr = &*self.entries.get();
            for i in 0..available {
                let back = available - i;
                let idx = head.wrapping_sub(back) & (FLIGHT_RING_ENTRIES - 1);
                out[i] = arr[idx];
            }
        }
        available
    }
}

static FLIGHT_RINGS: [FlightEventRing; MAX_CPUS] = [const { FlightEventRing::new() }; MAX_CPUS];
static FLIGHT_RECORDER_ARMED: AtomicBool = AtomicBool::new(false);

#[cfg(all(target_arch = "x86_64", not(kani)))]
#[inline(always)]
pub fn read_tsc() -> u64 {
    let lo: u32;
    let hi: u32;
    unsafe {
        core::arch::asm!(
            "rdtsc",
            out("eax") lo,
            out("edx") hi,
            options(nomem, nostack, preserves_flags)
        );
    }
    ((hi as u64) << 32) | (lo as u64)
}

#[cfg(not(all(target_arch = "x86_64", not(kani))))]
#[inline(always)]
pub fn read_tsc() -> u64 {
    0
}

pub fn init_flight_recorder() {
    FLIGHT_RECORDER_ARMED.store(true, Ordering::Release);
}

#[inline]
pub fn is_armed() -> bool {
    FLIGHT_RECORDER_ARMED.load(Ordering::Acquire)
}

#[inline(always)]
pub fn record_flight_event(kind: u8, vector_or_irq: u16, arg0: u64, verdict: i64) {
    if !FLIGHT_RECORDER_ARMED.load(Ordering::Relaxed) {
        return;
    }
    let core = crate::arch::smp::current_cpu_id() as usize;
    let slot_core = if core < MAX_CPUS { core } else { core % MAX_CPUS };
    let ev = FlightEvent {
        tsc: read_tsc(),
        arg0,
        verdict,
        core_id: slot_core as u16,
        vector_or_irq,
        kind,
        _reserved: [0u8; 3],
    };
    FLIGHT_RINGS[slot_core].push(ev);
}

pub fn snapshot_core_recent(core_id: usize, out: &mut [FlightEvent]) -> usize {
    if core_id >= MAX_CPUS {
        return 0;
    }
    FLIGHT_RINGS[core_id].snapshot_recent(out)
}

pub fn total_events_all_cores() -> u64 {
    let mut sum = 0u64;
    for ring in FLIGHT_RINGS.iter() {
        sum = sum.wrapping_add(ring.total_recorded.load(Ordering::Acquire));
    }
    sum
}
