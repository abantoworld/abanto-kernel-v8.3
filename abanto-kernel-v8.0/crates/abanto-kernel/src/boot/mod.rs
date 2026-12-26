//! Sovereign `ABANTO-BOOT v1` runtime handoff holder (`#![no_std]`, zero-heap).

pub use abanto_abi::boot_handoff::{
    AbantoBootHandoff, BootCapsule, BootCoreSlot, BootTopologyMode, CapsuleRole, PhysMemorySpan,
    ScanoutSurface, SpanKind, ABANTO_BOOT_MAGIC, ABANTO_BOOT_VERSION,
};

use core::sync::atomic::{AtomicPtr, Ordering};

static HANDOFF_PTR: AtomicPtr<AbantoBootHandoff> = AtomicPtr::new(core::ptr::null_mut());

fn resolve_handoff_ptr(raw_addr: u64) -> Option<*const AbantoBootHandoff> {
    if raw_addr == 0 || (raw_addr & 0x7) != 0 {
        return None;
    }
    let upper = raw_addr >> 47;
    if upper != 0 && upper != 0x1_FFFF {
        return None;
    }
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    let effective_ptr: *const AbantoBootHandoff = if raw_addr < 0xFFFF_8000_0000_0000 {
        0xFFFF_8000_0000_0000u64.wrapping_add(raw_addr) as *const AbantoBootHandoff
    } else {
        raw_addr as *const AbantoBootHandoff
    };
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    let effective_ptr: *const AbantoBootHandoff = raw_addr as *const AbantoBootHandoff;
    Some(effective_ptr)
}

/// Safely reads the first header fields (`magic`, `version`) for boot diagnostics.
pub fn peek_handoff_header(raw_addr: u64) -> (u64, u32) {
    let Some(effective_ptr) = resolve_handoff_ptr(raw_addr) else {
        return (0, 0);
    };
    unsafe {
        let base = effective_ptr as *const u8;
        let magic = core::ptr::read_volatile(base as *const u64);
        let version = core::ptr::read_volatile(base.add(8) as *const u32);
        (magic, version)
    }
}

/// Returns a short static diagnostic reason describing why `raw_addr` failed validation.
pub fn diagnose_handoff(raw_addr: u64) -> &'static str {
    if raw_addr == 0 {
        return "NULL";
    }
    if (raw_addr & 0x7) != 0 {
        return "UNALIGNED";
    }
    let upper = raw_addr >> 47;
    if upper != 0 && upper != 0x1_FFFF {
        return "NON_CANONICAL";
    }
    let (magic, version) = peek_handoff_header(raw_addr);
    if magic != ABANTO_BOOT_MAGIC {
        return "BAD_MAGIC";
    }
    if version != ABANTO_BOOT_VERSION {
        return "BAD_VERSION";
    }
    "OK"
}

/// Records and validates the `ABANTO-BOOT v1` handoff block passed in `RDI`.
pub fn register_boot_handoff(raw_addr: u64) -> Option<&'static AbantoBootHandoff> {
    let effective_ptr = resolve_handoff_ptr(raw_addr)?;
    let (magic, version) = unsafe {
        let base = effective_ptr as *const u8;
        (
            core::ptr::read_volatile(base as *const u64),
            core::ptr::read_volatile(base.add(8) as *const u32),
        )
    };
    if magic != ABANTO_BOOT_MAGIC || version != ABANTO_BOOT_VERSION {
        return None;
    }
    let handoff = unsafe { &*effective_ptr };
    if !handoff.is_valid() {
        return None;
    }
    HANDOFF_PTR.store(effective_ptr as *mut AbantoBootHandoff, Ordering::Release);
    Some(handoff)
}

/// Retrieves the validated `ABANTO-BOOT v1` handoff block.
#[inline]
pub fn boot_handoff() -> Option<&'static AbantoBootHandoff> {
    let ptr = HANDOFF_PTR.load(Ordering::Acquire);
    if ptr.is_null() {
        None
    } else {
        Some(unsafe { &*ptr })
    }
}
