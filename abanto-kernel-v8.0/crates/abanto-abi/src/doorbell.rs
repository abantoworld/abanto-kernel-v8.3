//! Lock-Free SPSC Async Doorbell Ring IPC Contract (`abanto-abi::doorbell`)
//!
//! Zero-heap, `#[repr(C)]` single-producer / single-consumer (SPSC) ring buffer
//! mapped inside Zero-Copy Grant pages (`SYS_GRANT_CREATE` / `SYS_GRANT_MAP`)
//! to exchange batched network / I/O descriptors between Ring-3 domains
//! (e.g. `chrome.aep` <-> `netstack.adm`) without per-packet syscall traps.

use core::cell::UnsafeCell;
use core::mem::size_of;
use core::sync::atomic::{fence, AtomicU32, AtomicU64, Ordering};

/// Magic identifier `"DBR8"` in little-endian u32.
pub const DOORBELL_MAGIC: u32 = 0x4442_5238;

/// Fixed SPSC descriptor ring capacity (must be a power of 2).
pub const DOORBELL_CAP: usize = 64;
pub const DOORBELL_MASK: u32 = (DOORBELL_CAP as u32) - 1;

/// Canonical syscall numbers (mirrors `abanto_abi::sovereign_call::SovereignCall`).
pub const DOORBELL_SYS_REGISTER: u64 = 30;
pub const DOORBELL_SYS_RING: u64 = 31;

/// Maximum concurrent kernel-tracked doorbell registrations.
pub const MAX_KERNEL_DOORBELLS: usize = 64;

/// Doorbell descriptor operation codes.
pub const DB_OP_NOP: u32 = 0;
pub const DB_OP_NET_TX: u32 = 1;
pub const DB_OP_NET_RX: u32 = 2;
pub const DB_OP_NET_POLL: u32 = 3;
pub const DB_OP_NET_BATCH: u32 = 4;

/// Descriptor / ring registration flags.
pub const DB_FLAG_WAIT_COMPLETION: u32 = 1 << 0;
pub const DB_FLAG_ZERO_COPY_GRANT: u32 = 1 << 1;
pub const DB_FLAG_BATCH_TAIL: u32 = 1 << 2;
pub const DB_FLAG_IRQ_WAKE: u32 = 1 << 3;

/// Fixed 64-byte cache-line-aligned doorbell descriptor entry.
#[repr(C, align(64))]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct DoorbellDesc {
    pub op: u32,
    pub flags: u32,
    pub conduit_slot: i32,
    pub status: i32,
    pub data_grant_id: u64,
    pub offset: u32,
    pub len: u32,
    pub bytes_done: u32,
    pub aux32: u32,
    pub tag: u64,
    pub aux0: u64,
    pub aux1: u64,
}

impl DoorbellDesc {
    pub const ZERO: Self = Self {
        op: DB_OP_NOP,
        flags: 0,
        conduit_slot: -1,
        status: 0,
        data_grant_id: 0,
        offset: 0,
        len: 0,
        bytes_done: 0,
        aux32: 0,
        tag: 0,
        aux0: 0,
        aux1: 0,
    };

    #[inline]
    pub const fn net_batch(
        op: u32,
        conduit_slot: i32,
        data_grant_id: u64,
        offset: u32,
        len: u32,
        tag: u64,
    ) -> Self {
        Self {
            op,
            flags: DB_FLAG_ZERO_COPY_GRANT,
            conduit_slot,
            status: 0,
            data_grant_id,
            offset,
            len,
            bytes_done: 0,
            aux32: 0,
            tag,
            aux0: 0,
            aux1: 0,
        }
    }
}

const _: () = assert!(size_of::<DoorbellDesc>() == 64);

/// Lock-free `#[repr(C)]` SPSC shared-memory doorbell ring header + 64 fixed descriptors.
///
/// Layout:
/// - Bytes `0..64`: Metadata & atomic producer/consumer indices (`head`, `tail`, `notify_armed`)
/// - Bytes `64..4160`: `slots: [DoorbellDesc; 64]` (`64 * 64 = 4096` bytes)
/// Total size: 4160 bytes (fits comfortably inside an 8 KiB / 2-page zero-copy grant).
#[repr(C, align(64))]
pub struct DoorbellRingHeader {
    pub magic: u32,
    pub capacity: u32,
    pub doorbell_id: u64,
    pub owner_domain: u32,
    pub peer_domain: u32,
    pub head: AtomicU32,
    pub tail: AtomicU32,
    pub notify_armed: AtomicU32,
    pub irq_seq: AtomicU32,
    pub submitted_batches: AtomicU64,
    pub completed_batches: AtomicU64,
    pub dropped: AtomicU64,
    pub slots: UnsafeCell<[DoorbellDesc; DOORBELL_CAP]>,
}

// SAFETY: `DoorbellRingHeader` enforces SPSC ordering with Acquire/Release fences on `head` and `tail`.
unsafe impl Sync for DoorbellRingHeader {}

const _: () = assert!(size_of::<DoorbellRingHeader>() == 64 + DOORBELL_CAP * 64);

impl DoorbellRingHeader {
    /// Initializes a zero-heap SPSC doorbell ring in place inside granted memory.
    pub fn init_in_place(&mut self, doorbell_id: u64, owner_domain: u32, peer_domain: u32) {
        self.magic = DOORBELL_MAGIC;
        self.capacity = DOORBELL_CAP as u32;
        self.doorbell_id = doorbell_id;
        self.owner_domain = owner_domain;
        self.peer_domain = peer_domain;
        self.head = AtomicU32::new(0);
        self.tail = AtomicU32::new(0);
        self.notify_armed = AtomicU32::new(1);
        self.irq_seq = AtomicU32::new(0);
        self.submitted_batches = AtomicU64::new(0);
        self.completed_batches = AtomicU64::new(0);
        self.dropped = AtomicU64::new(0);
        let slots = self.slots.get_mut();
        let mut i = 0usize;
        while i < DOORBELL_CAP {
            slots[i] = DoorbellDesc::ZERO;
            i += 1;
        }
        fence(Ordering::SeqCst);
    }

    #[inline]
    pub fn is_valid(&self) -> bool {
        self.magic == DOORBELL_MAGIC && self.capacity == DOORBELL_CAP as u32
    }

    #[inline]
    pub fn pending_count(&self) -> u32 {
        let tail = self.tail.load(Ordering::Acquire);
        let head = self.head.load(Ordering::Acquire);
        tail.wrapping_sub(head)
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.pending_count() == 0
    }

    #[inline]
    pub fn is_full(&self) -> bool {
        self.pending_count() >= DOORBELL_CAP as u32
    }

    /// Producer side: pushes one `DoorbellDesc` into the lock-free SPSC ring without syscalls.
    /// Returns `Ok(())` on success or `Err(())` if full.
    pub fn try_push(&self, desc: &DoorbellDesc) -> Result<(), ()> {
        if !self.is_valid() {
            return Err(());
        }
        let tail = self.tail.load(Ordering::Relaxed);
        let head = self.head.load(Ordering::Acquire);
        if tail.wrapping_sub(head) >= DOORBELL_CAP as u32 {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return Err(());
        }
        let idx = (tail & DOORBELL_MASK) as usize;
        // SAFETY: Single producer owns slots[tail & MASK] while `tail - head < capacity`.
        unsafe {
            let base = (*self.slots.get()).as_mut_ptr();
            core::ptr::write_volatile(base.add(idx), *desc);
        }
        self.tail.store(tail.wrapping_add(1), Ordering::Release);
        self.submitted_batches.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Consumer side: pops one ready `DoorbellDesc` from the lock-free SPSC ring without syscalls.
    pub fn try_pop(&self) -> Option<DoorbellDesc> {
        if !self.is_valid() {
            return None;
        }
        let head = self.head.load(Ordering::Relaxed);
        let tail = self.tail.load(Ordering::Acquire);
        if head == tail {
            return None;
        }
        let idx = (head & DOORBELL_MASK) as usize;
        // SAFETY: Producer published slot before advancing `tail` with `Ordering::Release`.
        let desc = unsafe {
            let base = (*self.slots.get()).as_ptr();
            core::ptr::read_volatile(base.add(idx))
        };
        self.head.store(head.wrapping_add(1), Ordering::Release);
        self.completed_batches.fetch_add(1, Ordering::Relaxed);
        Some(desc)
    }

    /// Returns true if the consumer has requested an async wake notification (`notify_armed != 0`).
    #[inline]
    pub fn needs_kick(&self) -> bool {
        self.notify_armed.load(Ordering::Acquire) != 0
    }

    #[inline]
    pub fn set_notify_armed(&self, armed: bool) {
        self.notify_armed
            .store(if armed { 1 } else { 0 }, Ordering::Release);
    }

    #[inline]
    pub fn bump_irq_seq(&self) -> u32 {
        self.irq_seq.fetch_add(1, Ordering::AcqRel).wrapping_add(1)
    }
}

/// Page-aligned 8 KiB container suitable for backing a `DoorbellRingHeader` inside `.bss`.
#[repr(C, align(4096))]
pub struct DoorbellRingPage {
    pub bytes: [u8; 8192],
}

impl DoorbellRingPage {
    pub const ZERO: Self = Self { bytes: [0u8; 8192] };

    #[inline]
    pub fn as_header_ptr(&mut self) -> *mut DoorbellRingHeader {
        self.bytes.as_mut_ptr() as *mut DoorbellRingHeader
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn proof_doorbell_index_always_in_bounds() {
        let head: u32 = kani::any();
        let tail: u32 = kani::any();
        kani::assume(tail.wrapping_sub(head) < DOORBELL_CAP as u32);
        let prod_idx = (tail & DOORBELL_MASK) as usize;
        let cons_idx = (head & DOORBELL_MASK) as usize;
        assert!(prod_idx < DOORBELL_CAP);
        assert!(cons_idx < DOORBELL_CAP);
    }
}
