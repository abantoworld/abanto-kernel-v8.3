//! AIMA CXL Pooled Memory Fabric & Unikernel (`UNK`) Direct-Boot Dispatcher (`#![no_std]`, zero-heap)
//!
//! Registers `SpanKind::CxlPooledMemory` regions from `ABANTO-BOOT v1` into static AIMA pool
//! descriptors and dispatches single-address-space execution when
//! `BootTopologyMode::UnikernelDirectSingle` is active.

use abanto_abi::boot_handoff::{AbantoBootHandoff, BootTopologyMode, PhysMemorySpan, SpanKind};
use abanto_abi::sovereign_call::KernelVerdict;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

pub const MAX_AIMA_POOLS: usize = 32;

#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct AimaPoolDescriptor {
    pub active: bool,
    pub pool_id: u32,
    pub numa_domain: u16,
    pub flags: u16,
    pub base_phys: u64,
    pub byte_len: u64,
    pub allocated_bytes: u64,
}

impl AimaPoolDescriptor {
    pub const EMPTY: Self = Self {
        active: false,
        pool_id: 0,
        numa_domain: 0,
        flags: 0,
        base_phys: 0,
        byte_len: 0,
        allocated_bytes: 0,
    };
}

struct AimaFabricState {
    pools: [AimaPoolDescriptor; MAX_AIMA_POOLS],
    pool_count: u32,
    total_cxl_bytes: u64,
    unk_active: bool,
    unk_entry_phys: u64,
    unk_arena_bytes: u64,
}

impl AimaFabricState {
    const fn new() -> Self {
        Self {
            pools: [AimaPoolDescriptor::EMPTY; MAX_AIMA_POOLS],
            pool_count: 0,
            total_cxl_bytes: 0,
            unk_active: false,
            unk_entry_phys: 0,
            unk_arena_bytes: 0,
        }
    }
}

struct AimaCell {
    lock: AtomicBool,
    inner: UnsafeCell<AimaFabricState>,
}

unsafe impl Sync for AimaCell {}

impl AimaCell {
    const fn new() -> Self {
        Self {
            lock: AtomicBool::new(false),
            inner: UnsafeCell::new(AimaFabricState::new()),
        }
    }

    #[inline]
    fn with_lock<R>(&self, f: impl FnOnce(&mut AimaFabricState) -> R) -> R {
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

static AIMA_FABRIC: AimaCell = AimaCell::new();
static AIMA_CXL_TOTAL: AtomicU64 = AtomicU64::new(0);

/// Registers a `SpanKind::CxlPooledMemory` descriptor into the static AIMA pool table.
pub fn aima_register_cxl_span(span: PhysMemorySpan) -> Result<u32, KernelVerdict> {
    if span.kind != SpanKind::CxlPooledMemory || span.byte_len == 0 || span.base_phys == 0 {
        return Err(KernelVerdict::ArenaOutOfBounds);
    }
    AIMA_FABRIC.with_lock(|st| {
        let idx = st.pool_count as usize;
        if idx >= MAX_AIMA_POOLS {
            return Err(KernelVerdict::ConduitExhausted);
        }
        let id = st.pool_count + 1;
        st.pools[idx] = AimaPoolDescriptor {
            active: true,
            pool_id: id,
            numa_domain: span.numa_domain,
            flags: span.flags,
            base_phys: span.base_phys,
            byte_len: span.byte_len,
            allocated_bytes: 0,
        };
        st.pool_count = id;
        st.total_cxl_bytes = st.total_cxl_bytes.saturating_add(span.byte_len);
        AIMA_CXL_TOTAL.store(st.total_cxl_bytes, Ordering::Release);
        Ok(id)
    })
}

/// Scans `ABANTO-BOOT v1` memory spans and populates all `CxlPooledMemory` AIMA pools.
pub fn aima_ingest_boot_handoff(handoff: &AbantoBootHandoff) -> u32 {
    let mut registered = 0u32;
    for span in handoff.memory_spans() {
        if span.is_cxl_pool() && aima_register_cxl_span(*span).is_ok() {
            registered += 1;
        }
    }
    registered
}

#[inline]
pub fn aima_total_cxl_bytes() -> u64 {
    AIMA_CXL_TOTAL.load(Ordering::Acquire)
}

/// Dispatches single-address-space execution (`UNK`) when
/// `BootTopologyMode::UnikernelDirectSingle` is active.
///
/// Returns `KernelVerdict::ResourceUnavailable` if invoked under `PureHybridMultiDomain`
/// or if no valid entry physical address was supplied.
pub fn aima_dispatch_unikernel(handoff: &AbantoBootHandoff) -> Result<(), KernelVerdict> {
    if handoff.topology != BootTopologyMode::UnikernelDirectSingle {
        return Err(KernelVerdict::ResourceUnavailable);
    }
    if handoff.unikernel_entry_phys == 0 {
        return Err(KernelVerdict::ArtifactRejected);
    }

    let entry_virt = handoff.hhdm_offset.saturating_add(handoff.unikernel_entry_phys);
    AIMA_FABRIC.with_lock(|st| {
        st.unk_active = true;
        st.unk_entry_phys = handoff.unikernel_entry_phys;
        st.unk_arena_bytes = handoff.unikernel_arena_bytes;
    });

    crate::kprintln!(
        "[AIMA-UNK] Direct-boot single-address-space handoff -> entry={:#x} arena={}B cxl={}B",
        entry_virt,
        handoff.unikernel_arena_bytes,
        aima_total_cxl_bytes()
    );

    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        let entry_fn: extern "C" fn(*const AbantoBootHandoff) -> ! =
            core::mem::transmute(entry_virt as usize);
        entry_fn(handoff as *const AbantoBootHandoff);
    }

    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    Ok(())
}
