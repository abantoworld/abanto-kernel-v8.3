//! Per-Core Lock-Free Multi-Queue NVMe Fabric (`#![no_std]`, zero-heap)
//!
//! Allocates static 64-byte `NvmeSqEntry` Submission Queues and 16-byte `NvmeCqEntry`
//! Completion Queues per CPU core (`0..63`) with strict `Ordering::Release` memory fences
//! and per-core MMIO doorbell writes (`BAR0 + 0x1000 + (2 * qid + is_cq) * (4 << dstrd)`).

use abanto_abi::sovereign_call::KernelVerdict;
use core::sync::atomic::{fence, AtomicU16, AtomicU32, AtomicU64, Ordering};

pub const MAX_NVME_QUEUES: usize = 64;
pub const NVME_QUEUE_DEPTH: usize = 32;
pub const NVME_DB_OFFSET: u64 = 0x1000;

/// 64-byte NVMe I/O Submission Queue Command Entry (exact hardware layout).
#[repr(C, align(64))]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct NvmeSqEntry {
    pub cdw0: u32,
    pub nsid: u32,
    pub rsvd0: u64,
    pub mptr: u64,
    pub prp1: u64,
    pub prp2: u64,
    pub cdw10: u32,
    pub cdw11: u32,
    pub cdw12: u32,
    pub cdw13: u32,
    pub cdw14: u32,
    pub cdw15: u32,
}

impl NvmeSqEntry {
    pub const ZERO: Self = Self {
        cdw0: 0,
        nsid: 0,
        rsvd0: 0,
        mptr: 0,
        prp1: 0,
        prp2: 0,
        cdw10: 0,
        cdw11: 0,
        cdw12: 0,
        cdw13: 0,
        cdw14: 0,
        cdw15: 0,
    };

    #[inline]
    pub const fn block_fetch(cid: u16, nsid: u32, lba: u64, blocks_minus_1: u16, prp1: u64) -> Self {
        Self {
            cdw0: 0x02 | ((cid as u32) << 16),
            nsid,
            rsvd0: 0,
            mptr: 0,
            prp1,
            prp2: 0,
            cdw10: lba as u32,
            cdw11: (lba >> 32) as u32,
            cdw12: blocks_minus_1 as u32,
            cdw13: 0,
            cdw14: 0,
            cdw15: 0,
        }
    }

    #[inline]
    pub const fn block_commit(cid: u16, nsid: u32, lba: u64, blocks_minus_1: u16, prp1: u64) -> Self {
        Self {
            cdw0: 0x01 | ((cid as u32) << 16),
            nsid,
            rsvd0: 0,
            mptr: 0,
            prp1,
            prp2: 0,
            cdw10: lba as u32,
            cdw11: (lba >> 32) as u32,
            cdw12: blocks_minus_1 as u32,
            cdw13: 0,
            cdw14: 0,
            cdw15: 0,
        }
    }
}

/// 16-byte NVMe I/O Completion Queue Entry (exact hardware layout).
#[repr(C, align(16))]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct NvmeCqEntry {
    pub result: u32,
    pub rsvd: u32,
    pub sq_head: u16,
    pub sq_id: u16,
    pub cid: u16,
    pub status: u16,
}

impl NvmeCqEntry {
    pub const ZERO: Self = Self {
        result: 0,
        rsvd: 0,
        sq_head: 0,
        sq_id: 0,
        cid: 0,
        status: 0,
    };

    #[inline]
    pub const fn phase(&self) -> u16 {
        self.status & 1
    }

    #[inline]
    pub const fn status_code(&self) -> u16 {
        self.status >> 1
    }
}

/// Per-core cache-line-aligned lock-free NVMe SQ/CQ pair (`0..63`).
#[repr(C, align(64))]
pub struct NvmePerCoreQueue {
    pub sq: [NvmeSqEntry; NVME_QUEUE_DEPTH],
    pub cq: [NvmeCqEntry; NVME_QUEUE_DEPTH],
    pub sq_tail: AtomicU16,
    pub cq_head: AtomicU16,
    pub cq_phase: AtomicU16,
    pub next_cid: AtomicU16,
    pub submitted: AtomicU64,
    pub completed: AtomicU64,
    pub qid: AtomicU32,
}

impl NvmePerCoreQueue {
    pub const fn new() -> Self {
        Self {
            sq: [NvmeSqEntry::ZERO; NVME_QUEUE_DEPTH],
            cq: [NvmeCqEntry::ZERO; NVME_QUEUE_DEPTH],
            sq_tail: AtomicU16::new(0),
            cq_head: AtomicU16::new(0),
            cq_phase: AtomicU16::new(1),
            next_cid: AtomicU16::new(1),
            submitted: AtomicU64::new(0),
            completed: AtomicU64::new(0),
            qid: AtomicU32::new(0),
        }
    }

    /// Lock-free submission onto this core's SQ with `Release` fence and MMIO doorbell ring.
    ///
    /// # Safety
    /// Caller must ensure `bar0_va` maps the controller's uncached register window (or 0 in dry mode).
    pub unsafe fn submit_and_ring(
        &mut self,
        core_idx: usize,
        bar0_va: u64,
        dstrd: u32,
        mut cmd: NvmeSqEntry,
    ) -> Result<u16, KernelVerdict> {
        let qid = (core_idx as u32) + 1;
        self.qid.store(qid, Ordering::Release);

        let cid = self.next_cid.fetch_add(1, Ordering::AcqRel);
        cmd.cdw0 = (cmd.cdw0 & 0x0000_FFFF) | ((cid as u32) << 16);

        let tail = self.sq_tail.load(Ordering::Acquire) as usize;
        let slot = tail & (NVME_QUEUE_DEPTH - 1);
        self.sq[slot] = cmd;

        let next_tail = ((tail + 1) & (NVME_QUEUE_DEPTH - 1)) as u16;
        fence(Ordering::Release);
        self.sq_tail.store(next_tail, Ordering::Release);
        self.submitted.fetch_add(1, Ordering::Relaxed);

        if bar0_va != 0 {
            let stride = 4u64 << (dstrd & 0xF);
            let sq_db_addr = bar0_va + NVME_DB_OFFSET + ((2 * qid) as u64) * stride;
            #[cfg(all(target_arch = "x86_64", not(kani)))]
            unsafe {
                core::ptr::write_volatile(sq_db_addr as *mut u32, next_tail as u32);
            }
            #[cfg(not(all(target_arch = "x86_64", not(kani))))]
            let _ = sq_db_addr;
        }

        Ok(cid)
    }

    /// Harvests one completed CQ entry for this core and rings the CQ head doorbell.
    pub unsafe fn poll_completion(
        &mut self,
        core_idx: usize,
        bar0_va: u64,
        dstrd: u32,
    ) -> Option<NvmeCqEntry> {
        let head = self.cq_head.load(Ordering::Acquire) as usize;
        let slot = head & (NVME_QUEUE_DEPTH - 1);
        let phase = self.cq_phase.load(Ordering::Acquire);
        let entry = self.cq[slot];
        if entry.phase() != phase {
            return None;
        }

        let mut next_head = head + 1;
        let mut next_phase = phase;
        if next_head >= NVME_QUEUE_DEPTH {
            next_head = 0;
            next_phase ^= 1;
        }
        fence(Ordering::Release);
        self.cq_head.store(next_head as u16, Ordering::Release);
        self.cq_phase.store(next_phase, Ordering::Release);
        self.completed.fetch_add(1, Ordering::Relaxed);

        if bar0_va != 0 {
            let qid = (core_idx as u32) + 1;
            let stride = 4u64 << (dstrd & 0xF);
            let cq_db_addr = bar0_va + NVME_DB_OFFSET + ((2 * qid + 1) as u64) * stride;
            #[cfg(all(target_arch = "x86_64", not(kani)))]
            unsafe {
                core::ptr::write_volatile(cq_db_addr as *mut u32, next_head as u32);
            }
            #[cfg(not(all(target_arch = "x86_64", not(kani))))]
            let _ = cq_db_addr;
        }

        Some(entry)
    }
}

/// Static 64-core NVMe multi-queue fabric container.
pub struct NvmeMultiQueueEngine {
    pub bar0_va: AtomicU64,
    pub dstrd: AtomicU32,
    pub queues: [NvmePerCoreQueue; MAX_NVME_QUEUES],
}

impl NvmeMultiQueueEngine {
    pub const fn new() -> Self {
        Self {
            bar0_va: AtomicU64::new(0),
            dstrd: AtomicU32::new(0),
            queues: [const { NvmePerCoreQueue::new() }; MAX_NVME_QUEUES],
        }
    }

    pub fn bind_controller(&self, bar0_va: u64, dstrd: u32) {
        self.bar0_va.store(bar0_va, Ordering::Release);
        self.dstrd.store(dstrd & 0xF, Ordering::Release);
    }

    /// Submits a command on the calling core's dedicated NVMe queue (`0..63`).
    pub unsafe fn submit_on_core(&mut self, core_idx: usize, cmd: NvmeSqEntry) -> Result<u16, KernelVerdict> {
        if core_idx >= MAX_NVME_QUEUES {
            return Err(KernelVerdict::ArenaOutOfBounds);
        }
        let bar0 = self.bar0_va.load(Ordering::Acquire);
        let dstrd = self.dstrd.load(Ordering::Acquire);
        unsafe { self.queues[core_idx].submit_and_ring(core_idx, bar0, dstrd, cmd) }
    }
}

pub static mut NVME_MULTIQUEUE: NvmeMultiQueueEngine = NvmeMultiQueueEngine::new();
