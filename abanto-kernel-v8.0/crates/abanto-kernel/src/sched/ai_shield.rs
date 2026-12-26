//! Fixed-Point Q16.16 AI Behavioral Telemetry Shield (`#![no_std]`, zero-heap)
//!
//! Evaluates per-domain execution behavior directly inside the Ring-0 scheduler timer tick
//! and returns `KernelVerdict::DomainQuarantined` when anomaly thresholds are exceeded.

use abanto_abi::sovereign_call::KernelVerdict;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, Ordering};

pub type Q16 = i32;
pub const MAX_TELEMETRY_DOMAINS: usize = 64;

#[inline(always)]
pub const fn q16_int(v: i32) -> Q16 {
    v << 16
}

#[inline(always)]
pub const fn q16_mul(a: Q16, b: Q16) -> Q16 {
    (((a as i64) * (b as i64)) >> 16) as i32
}

#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct DomainTelemetry {
    pub domain_id: u64,
    pub active: bool,
    pub trap_burst: u32,
    pub seal_mismatches: u32,
    pub fault_burst: u32,
    pub conduit_drops: u32,
    pub risk_ewma_q16: Q16,
    pub granted_quantum: u32,
    pub quarantined: bool,
}

impl DomainTelemetry {
    pub const EMPTY: Self = Self {
        domain_id: 0,
        active: false,
        trap_burst: 0,
        seal_mismatches: 0,
        fault_burst: 0,
        conduit_drops: 0,
        risk_ewma_q16: 0,
        granted_quantum: 8,
        quarantined: false,
    };
}

pub struct AiSchedulerShield {
    pub domains: [DomainTelemetry; MAX_TELEMETRY_DOMAINS],
    weights: [Q16; 4],
    bias: Q16,
    pub quarantined_total: u64,
}

impl AiSchedulerShield {
    pub const BASE_QUANTUM: u32 = 8;
    pub const BOOST_QUANTUM: u32 = 16;
    pub const THROTTLE_QUANTUM: u32 = 2;

    const THROTTLE_THRESHOLD: Q16 = 0x0002_8000;   // 2.50
    const QUARANTINE_THRESHOLD: Q16 = 0x0005_0000; // 5.00

    pub const fn new() -> Self {
        Self {
            domains: [DomainTelemetry::EMPTY; MAX_TELEMETRY_DOMAINS],
            weights: [
                0x0000_0400, // trap burst weight
                0x0003_0000, // capability seal mismatch penalty (3.0)
                0x0000_8000, // page/protection fault burst (0.5)
                0x0000_4000, // conduit ring drop (0.25)
            ],
            bias: -0x0000_8000,
            quarantined_total: 0,
        }
    }

    pub fn register(&mut self, domain_id: u64) {
        let slot = (domain_id as usize) & (MAX_TELEMETRY_DOMAINS - 1);
        self.domains[slot] = DomainTelemetry {
            domain_id,
            active: true,
            trap_burst: 0,
            seal_mismatches: 0,
            fault_burst: 0,
            conduit_drops: 0,
            risk_ewma_q16: 0,
            granted_quantum: Self::BASE_QUANTUM,
            quarantined: false,
        };
    }

    pub fn evaluate_tick(&mut self, domain_id: u64, is_interactive: bool) -> (KernelVerdict, u32) {
        let slot = (domain_id as usize) & (MAX_TELEMETRY_DOMAINS - 1);
        let d = &mut self.domains[slot];
        if !d.active || d.domain_id != domain_id {
            return (KernelVerdict::AkbOk, Self::BASE_QUANTUM);
        }
        if d.quarantined {
            return (KernelVerdict::DomainQuarantined, 0);
        }

        let x = [
            q16_int(d.trap_burst.min(255) as i32),
            q16_int(d.seal_mismatches.min(32) as i32),
            q16_int(d.fault_burst.min(64) as i32),
            q16_int(d.conduit_drops.min(64) as i32),
        ];

        let mut score = self.bias;
        for i in 0..4 {
            score = score.saturating_add(q16_mul(x[i], self.weights[i]));
        }
        score = score.clamp(0, q16_int(10));

        d.risk_ewma_q16 = ((d.risk_ewma_q16 * 3) + score) >> 2;
        d.trap_burst >>= 1;
        d.fault_burst >>= 1;
        d.conduit_drops >>= 1;

        if d.risk_ewma_q16 >= Self::QUARANTINE_THRESHOLD || d.seal_mismatches >= 2 {
            d.quarantined = true;
            d.granted_quantum = 0;
            self.quarantined_total = self.quarantined_total.saturating_add(1);
            (KernelVerdict::DomainQuarantined, 0)
        } else if d.risk_ewma_q16 >= Self::THROTTLE_THRESHOLD {
            d.granted_quantum = Self::THROTTLE_QUANTUM;
            (KernelVerdict::AkbOk, Self::THROTTLE_QUANTUM)
        } else {
            let q = if is_interactive {
                Self::BOOST_QUANTUM
            } else {
                Self::BASE_QUANTUM
            };
            d.granted_quantum = q;
            (KernelVerdict::AkbOk, q)
        }
    }
}

struct ShieldCell {
    lock: AtomicBool,
    inner: UnsafeCell<AiSchedulerShield>,
}

unsafe impl Sync for ShieldCell {}

impl ShieldCell {
    const fn new() -> Self {
        Self {
            lock: AtomicBool::new(false),
            inner: UnsafeCell::new(AiSchedulerShield::new()),
        }
    }

    #[inline]
    fn with_lock<R>(&self, f: impl FnOnce(&mut AiSchedulerShield) -> R) -> R {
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

static SCHED_AI_SHIELD: ShieldCell = ShieldCell::new();

pub fn register_telemetry_domain(domain_id: u64) {
    SCHED_AI_SHIELD.with_lock(|s| s.register(domain_id));
}

pub fn evaluate_domain_telemetry(domain_id: u64, is_interactive: bool) -> (KernelVerdict, u32) {
    SCHED_AI_SHIELD.with_lock(|s| s.evaluate_tick(domain_id, is_interactive))
}
