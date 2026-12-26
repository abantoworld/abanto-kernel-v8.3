//! Tier 3 Ring-0 Live Kernel Patching (`#![no_std]`, zero-heap).
//!
//! Provides a static 32-slot `LivePatchTable` using 14-byte x86_64
//! `jmp qword ptr [rip+0]` (`0xFF 0x25 0x00 0x00 0x00 0x00` + `u64` target)
//! atomic code patching guarded by `CR0.WP` toggle, `mfence`, and 3-Epoch
//! Quiescent Reclamation (`advance_quiescent_epoch`).

use abanto_abi::sovereign_call::KernelVerdict;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

pub const MAX_LIVE_PATCHES: usize = 32;
pub const PATCH_TRAMPOLINE_LEN: usize = 14;
pub const QUIESCENT_EPOCHS_REQUIRED: u32 = 3;

#[repr(C)]
#[derive(Copy, Clone)]
pub struct LivePatchSlot {
    pub active: bool,
    pub patch_id: u32,
    pub installed_epoch: u32,
    pub target_addr: u64,
    pub replacement_addr: u64,
    pub original_bytes: [u8; PATCH_TRAMPOLINE_LEN],
}

impl LivePatchSlot {
    pub const EMPTY: Self = Self {
        active: false,
        patch_id: 0,
        installed_epoch: 0,
        target_addr: 0,
        replacement_addr: 0,
        original_bytes: [0u8; PATCH_TRAMPOLINE_LEN],
    };
}

#[repr(C)]
pub struct LivePatchTable {
    pub armed: bool,
    pub quiescent_epoch: u32,
    pub next_patch_id: u32,
    pub slots: [LivePatchSlot; MAX_LIVE_PATCHES],
}

impl LivePatchTable {
    pub const fn new() -> Self {
        Self {
            armed: false,
            quiescent_epoch: 0,
            next_patch_id: 1,
            slots: [LivePatchSlot::EMPTY; MAX_LIVE_PATCHES],
        }
    }
}

static LIVE_PATCH_LOCK: AtomicBool = AtomicBool::new(false);
static mut LIVE_PATCH_TABLE: LivePatchTable = LivePatchTable::new();
static LIVE_PATCH_ARMED: AtomicBool = AtomicBool::new(false);
static QUIESCENT_EPOCH: AtomicU32 = AtomicU32::new(0);
static ACTIVE_PATCH_COUNT: AtomicU32 = AtomicU32::new(0);

#[inline(always)]
fn acquire_patch_lock() {
    while LIVE_PATCH_LOCK
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
}

#[inline(always)]
fn release_patch_lock() {
    LIVE_PATCH_LOCK.store(false, Ordering::Release);
}

#[cfg(all(target_arch = "x86_64", not(kani)))]
#[inline(always)]
unsafe fn read_cr0() -> u64 {
    let val: u64;
    unsafe {
        core::arch::asm!("mov {}, cr0", out(reg) val, options(nomem, nostack, preserves_flags));
    }
    val
}

#[cfg(all(target_arch = "x86_64", not(kani)))]
#[inline(always)]
unsafe fn write_cr0(val: u64) {
    unsafe {
        core::arch::asm!("mov cr0, {}", in(reg) val, options(nomem, nostack, preserves_flags));
    }
}

#[cfg(all(target_arch = "x86_64", not(kani)))]
#[inline(always)]
unsafe fn patch_14_bytes_with_wp_toggle(dst: *mut u8, bytes: &[u8; PATCH_TRAMPOLINE_LEN]) {
    const CR0_WP_BIT: u64 = 1 << 16;
    unsafe {
        let saved_rflags: u64;
        core::arch::asm!("pushfq; pop {}; cli", out(reg) saved_rflags, options(nomem, preserves_flags));
        let orig_cr0 = read_cr0();
        if (orig_cr0 & CR0_WP_BIT) != 0 {
            write_cr0(orig_cr0 & !CR0_WP_BIT);
        }
        core::arch::asm!("mfence", options(nostack, preserves_flags));
        let mut i = 0usize;
        while i < PATCH_TRAMPOLINE_LEN {
            core::ptr::write_volatile(dst.add(i), bytes[i]);
            i += 1;
        }
        core::arch::asm!("mfence", options(nostack, preserves_flags));
        if (orig_cr0 & CR0_WP_BIT) != 0 {
            write_cr0(orig_cr0);
        }
        core::arch::asm!("push {}; popfq", in(reg) saved_rflags, options(nomem, preserves_flags));
    }
}

#[cfg(not(all(target_arch = "x86_64", not(kani))))]
#[inline(always)]
unsafe fn patch_14_bytes_with_wp_toggle(_dst: *mut u8, _bytes: &[u8; PATCH_TRAMPOLINE_LEN]) {}

#[inline]
pub fn build_jmp_rip_trampoline(target_va: u64) -> [u8; PATCH_TRAMPOLINE_LEN] {
    let addr = target_va.to_le_bytes();
    [
        0xFF, 0x25, 0x00, 0x00, 0x00, 0x00,
        addr[0], addr[1], addr[2], addr[3], addr[4], addr[5], addr[6], addr[7],
    ]
}

pub fn init_live_patch_table() {
    acquire_patch_lock();
    unsafe {
        let tbl = &mut *core::ptr::addr_of_mut!(LIVE_PATCH_TABLE);
        *tbl = LivePatchTable::new();
        tbl.armed = true;
    }
    QUIESCENT_EPOCH.store(0, Ordering::Release);
    ACTIVE_PATCH_COUNT.store(0, Ordering::Release);
    LIVE_PATCH_ARMED.store(true, Ordering::Release);
    release_patch_lock();
}

#[inline]
pub fn is_armed() -> bool {
    LIVE_PATCH_ARMED.load(Ordering::Acquire)
}

#[inline]
pub fn active_patch_count() -> u32 {
    ACTIVE_PATCH_COUNT.load(Ordering::Acquire)
}

#[inline]
pub fn quiescent_epoch() -> u32 {
    QUIESCENT_EPOCH.load(Ordering::Acquire)
}

/// Advances the 3-Epoch Quiescent Reclamation counter (typically from LAPIC timer ticks).
#[inline]
pub fn advance_quiescent_epoch() -> u32 {
    QUIESCENT_EPOCH.fetch_add(1, Ordering::AcqRel).wrapping_add(1)
}

#[inline]
pub fn is_slot_quiescent(installed_epoch: u32) -> bool {
    quiescent_epoch().wrapping_sub(installed_epoch) >= QUIESCENT_EPOCHS_REQUIRED
}

/// Registers and atomically patches `target_addr` with a 14-byte `jmp [rip+0]`
/// trampoline targeting `replacement_addr`.
///
/// # Safety
/// Caller must ensure `target_addr` points to writable/mapped Ring-0 executable code
/// at least 14 bytes long and `replacement_addr` is a valid Ring-0 routine with matching ABI.
pub unsafe fn register_and_apply_patch(
    target_addr: u64,
    replacement_addr: u64,
) -> Result<u32, KernelVerdict> {
    if !is_armed() {
        return Err(KernelVerdict::ResourceUnavailable);
    }
    if target_addr < 0xFFFF_8000_0000_0000 || replacement_addr < 0xFFFF_8000_0000_0000 {
        return Err(KernelVerdict::ArenaOutOfBounds);
    }

    acquire_patch_lock();
    let res = unsafe {
        let tbl = &mut *core::ptr::addr_of_mut!(LIVE_PATCH_TABLE);
        let mut free_idx = None;
        for (idx, slot) in tbl.slots.iter().enumerate() {
            if slot.active && slot.target_addr == target_addr {
                release_patch_lock();
                return Err(KernelVerdict::CapSealMismatch);
            }
            if !slot.active && free_idx.is_none() {
                free_idx = Some(idx);
            }
        }
        let Some(idx) = free_idx else {
            release_patch_lock();
            return Err(KernelVerdict::ConduitExhausted);
        };

        let mut original_bytes = [0u8; PATCH_TRAMPOLINE_LEN];
        let src_ptr = target_addr as *const u8;
        let mut i = 0usize;
        while i < PATCH_TRAMPOLINE_LEN {
            original_bytes[i] = core::ptr::read_volatile(src_ptr.add(i));
            i += 1;
        }

        let trampoline = build_jmp_rip_trampoline(replacement_addr);
        patch_14_bytes_with_wp_toggle(target_addr as *mut u8, &trampoline);

        let patch_id = tbl.next_patch_id;
        tbl.next_patch_id = tbl.next_patch_id.wrapping_add(1).max(1);
        let epoch_now = QUIESCENT_EPOCH.load(Ordering::Acquire);
        tbl.quiescent_epoch = epoch_now;
        tbl.slots[idx] = LivePatchSlot {
            active: true,
            patch_id,
            installed_epoch: epoch_now,
            target_addr,
            replacement_addr,
            original_bytes,
        };
        ACTIVE_PATCH_COUNT.fetch_add(1, Ordering::AcqRel);
        Ok(patch_id)
    };
    release_patch_lock();
    res
}

/// Reverts an active live patch after ensuring 3 quiescent epochs have elapsed.
///
/// # Safety
/// Target code address must remain mapped in Ring-0 text.
pub unsafe fn revert_patch(patch_id: u32) -> KernelVerdict {
    if !is_armed() {
        return KernelVerdict::ResourceUnavailable;
    }
    acquire_patch_lock();
    let verdict = unsafe {
        let tbl = &mut *core::ptr::addr_of_mut!(LIVE_PATCH_TABLE);
        let mut found = KernelVerdict::InvalidVector;
        for slot in tbl.slots.iter_mut() {
            if slot.active && slot.patch_id == patch_id {
                if !is_slot_quiescent(slot.installed_epoch) {
                    found = KernelVerdict::PulseTimeout;
                    break;
                }
                patch_14_bytes_with_wp_toggle(slot.target_addr as *mut u8, &slot.original_bytes);
                *slot = LivePatchSlot::EMPTY;
                let prev = ACTIVE_PATCH_COUNT.load(Ordering::Acquire);
                if prev > 0 {
                    ACTIVE_PATCH_COUNT.store(prev - 1, Ordering::Release);
                }
                found = KernelVerdict::AkbOk;
                break;
            }
        }
        found
    };
    release_patch_lock();
    verdict
}
