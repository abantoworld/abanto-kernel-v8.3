//! Sovereign `ABANTO-BOOT v1` runtime handoff holder (`#![no_std]`, zero-heap).

pub use abanto_abi::boot_handoff::{
    AbantoBootHandoff, BootCapsule, BootCoreSlot, BootTopologyMode, CapsuleRole, PhysMemorySpan,
    ScanoutSurface, SpanKind, ABANTO_BOOT_MAGIC, ABANTO_BOOT_VERSION,
};

use core::sync::atomic::{AtomicPtr, Ordering};

static HANDOFF_PTR: AtomicPtr<AbantoBootHandoff> = AtomicPtr::new(core::ptr::null_mut());

/// Records and validates the `ABANTO-BOOT v1` handoff block passed in `RDI`.
pub fn register_boot_handoff(ptr: *const AbantoBootHandoff) -> Option<&'static AbantoBootHandoff> {
    if ptr.is_null() {
        return None;
    }
    let addr = ptr as u64;
    if (addr & 0x7) != 0 {
        return None;
    }
    let upper = addr >> 47;
    if upper != 0 && upper != 0x1_FFFF {
        return None;
    }
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    let effective_ptr: *const AbantoBootHandoff = if addr < 0xFFFF_8000_0000_0000 {
        0xFFFF_8000_0000_0000u64.wrapping_add(addr) as *const AbantoBootHandoff
    } else {
        ptr
    };
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    let effective_ptr: *const AbantoBootHandoff = ptr;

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
