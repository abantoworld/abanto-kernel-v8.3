//! Power-Fail-Safe NVMe Persistent I/O Engine (`crates/driver-nvme/src/persist_io.rs`)
//!
//! 100% `#![no_std]`, strictly zero-heap Ring-3 NVMe submission/completion engine
//! implementing:
//! - `NVME_OP_READ` (`0x02`) — DMA block load into granted physical frames
//! - `NVME_OP_WRITE` (`0x01`) — DMA block store from granted physical frames
//! - `NVME_OP_FLUSH` (`0x00`) — Hardware volatile write cache drain
//!
//! Every Submission Queue (SQ) and Completion Queue (CQ) doorbell write executes
//! after `core::sync::atomic::fence(Ordering::Release)` so descriptor memory is
//! globally visible before the NVMe controller fetches it over PCIe DMA.
//! Zero POSIX conventions or foreign symbols.

use abanto_abi::grant::{GrantCreateRequest, GRANT_FLAG_NO_CACHE, GRANT_PERM_RW, GRANT_PEER_ANY_ADM};
use abanto_abi::nvme_conduit::{
    NvmeConduitAck, NvmeConduitOp, NvmeConduitReq, NVME_CONDUIT_MAGIC, NVME_OP_FLUSH,
    NVME_OP_READ, NVME_OP_WRITE, NVME_PERSIST_SECTOR_BYTES,
};
use abanto_abi::sovereign_call::{ab_grant_forge, ab_grant_reclaim, KernelVerdict};
use core::sync::atomic::{fence, Ordering};

/// Canonical NVMe Submission Queue Depth (must match I/O SQ/CQ creation).
pub const NVME_PERSIST_QUEUE_DEPTH: usize = 64;

/// Maximum single-command PRP1 transfer size (one 4 KiB physical frame).
pub const NVME_PRP1_PAGE_BYTES: usize = 4096;

/// Bounded CQ completion spin budget (prevents infinite hangs on dead hardware).
pub const NVME_CQ_SPIN_LIMIT: u32 = 2_000_000;

/// 64-byte NVMe Submission Queue Entry (SQE) layout per NVMe 1.4/2.0 Base Spec.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct NvmeSqCmd {
    pub cdw0: u32,
    pub nsid: u32,
    pub rsvd2: [u32; 2],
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

impl NvmeSqCmd {
    pub const ZERO: Self = Self {
        cdw0: 0,
        nsid: 0,
        rsvd2: [0; 2],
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
}

/// 16-byte NVMe Completion Queue Entry (CQE) layout per NVMe 1.4/2.0 Base Spec.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct NvmeCqSlot {
    pub dw0: u32,
    pub dw1: u32,
    pub sq_head_id: u32,
    pub cid_status: u32,
}

impl NvmeCqSlot {
    #[inline]
    pub const fn status_field(&self) -> u16 {
        ((self.cid_status >> 17) & 0x7FFF) as u16
    }

    #[inline]
    pub const fn phase_bit(&self) -> u16 {
        ((self.cid_status >> 16) & 1) as u16
    }

    #[inline]
    pub const fn command_id(&self) -> u16 {
        (self.cid_status & 0xFFFF) as u16
    }
}

/// Power-fail-safe persistent NVMe I/O queue engine operating inside `nvme.adm`.
#[repr(C)]
pub struct NvmePersistEngine {
    pub mmio_va: u64,
    pub doorbell_stride_bytes: usize,
    pub io_qid: u16,
    pub sq_tail: u16,
    pub cq_head: u16,
    pub cq_phase: u16,
    pub next_cid: u16,
    pub nsid: u32,
    pub sector_bytes: usize,
    pub ns_lba_count: u64,
    pub io_sq_va: u64,
    pub io_sq_phys: u64,
    pub io_cq_va: u64,
    pub io_cq_phys: u64,
    pub dma_va: u64,
    pub dma_phys: u64,
    pub dma_bytes: usize,
    pub dma_grant_id: u64,
    pub load_ops: u64,
    pub store_ops: u64,
    pub flush_ops: u64,
    pub last_nvme_status: u16,
    pub online: bool,
}

impl NvmePersistEngine {
    pub const EMPTY: Self = Self {
        mmio_va: 0,
        doorbell_stride_bytes: 4,
        io_qid: 1,
        sq_tail: 0,
        cq_head: 0,
        cq_phase: 1,
        next_cid: 1,
        nsid: 1,
        sector_bytes: NVME_PERSIST_SECTOR_BYTES,
        ns_lba_count: 0,
        io_sq_va: 0,
        io_sq_phys: 0,
        io_cq_va: 0,
        io_cq_phys: 0,
        dma_va: 0,
        dma_phys: 0,
        dma_bytes: 0,
        dma_grant_id: 0,
        load_ops: 0,
        store_ops: 0,
        flush_ops: 0,
        last_nvme_status: 0,
        online: false,
    };

    /// Configures controller BAR0 MMIO, I/O queue pair addresses, and DMA bounce span.
    #[allow(clippy::too_many_arguments)]
    pub fn configure(
        &mut self,
        mmio_va: u64,
        doorbell_stride_bytes: usize,
        io_sq_va: u64,
        io_sq_phys: u64,
        io_cq_va: u64,
        io_cq_phys: u64,
        dma_va: u64,
        dma_phys: u64,
        dma_bytes: usize,
        nsid: u32,
        ns_lba_count: u64,
        sector_bytes: usize,
    ) -> Result<(), KernelVerdict> {
        if mmio_va == 0
            || io_sq_va == 0
            || io_sq_phys == 0
            || io_cq_va == 0
            || io_cq_phys == 0
            || dma_va == 0
            || dma_phys == 0
            || dma_bytes < NVME_PERSIST_SECTOR_BYTES
        {
            return Err(KernelVerdict::ArenaOutOfBounds);
        }
        let stride = doorbell_stride_bytes.max(4);
        self.mmio_va = mmio_va;
        self.doorbell_stride_bytes = stride;
        self.io_qid = 1;
        self.sq_tail = 0;
        self.cq_head = 0;
        self.cq_phase = 1;
        self.next_cid = 1;
        self.nsid = nsid.max(1);
        self.sector_bytes = if sector_bytes >= NVME_PERSIST_SECTOR_BYTES && sector_bytes <= NVME_PRP1_PAGE_BYTES {
            sector_bytes
        } else {
            NVME_PERSIST_SECTOR_BYTES
        };
        self.ns_lba_count = ns_lba_count;
        self.io_sq_va = io_sq_va;
        self.io_sq_phys = io_sq_phys;
        self.io_cq_va = io_cq_va;
        self.io_cq_phys = io_cq_phys;
        self.dma_va = dma_va;
        self.dma_phys = dma_phys;
        self.dma_bytes = dma_bytes;
        self.last_nvme_status = 0;
        self.online = true;
        Ok(())
    }

    /// Forges a Ring-0 capability-backed DMA page grant (`AbGrantForge`) so peer domains
    /// (such as `abantofs.adm`) can share the backing transfer pages zero-copy.
    pub fn forge_dma_grant(&mut self, peer_domain: u64) -> Result<u64, KernelVerdict> {
        if self.dma_va == 0 || self.dma_bytes == 0 {
            return Err(KernelVerdict::ArenaOutOfBounds);
        }
        let mut req = GrantCreateRequest::new(
            self.dma_va,
            self.dma_bytes as u64,
            if peer_domain == 0 { GRANT_PEER_ANY_ADM } else { peer_domain },
            GRANT_PERM_RW,
            GRANT_FLAG_NO_CACHE,
        );
        let rc = ab_grant_forge(&mut req);
        if rc < 0 {
            return Err(KernelVerdict::from_i64(rc));
        }
        let gid = if req.out_grant_id != 0 { req.out_grant_id } else { rc as u64 };
        self.dma_grant_id = gid;
        Ok(gid)
    }

    /// Releases any previously forged DMA grant via Ring-0 `AbGrantReclaim`.
    pub fn reclaim_dma_grant(&mut self) -> KernelVerdict {
        if self.dma_grant_id == 0 {
            return KernelVerdict::AkbOk;
        }
        let gid = self.dma_grant_id;
        self.dma_grant_id = 0;
        ab_grant_reclaim(gid)
    }

    #[inline]
    unsafe fn ring_sq_doorbell(&self, new_tail: u16) {
        let off = 0x1000usize + (2 * (self.io_qid as usize)) * self.doorbell_stride_bytes;
        let reg = (self.mmio_va + off as u64) as *mut u32;
        fence(Ordering::Release);
        unsafe {
            core::ptr::write_volatile(reg, new_tail as u32);
        }
    }

    #[inline]
    unsafe fn ring_cq_doorbell(&self, new_head: u16) {
        let off = 0x1000usize + (2 * (self.io_qid as usize) + 1) * self.doorbell_stride_bytes;
        let reg = (self.mmio_va + off as u64) as *mut u32;
        fence(Ordering::Release);
        unsafe {
            core::ptr::write_volatile(reg, new_head as u32);
        }
    }

    /// Writes a 64-byte NVMe SQE, releases the SQ doorbell, and waits for its matching CQE.
    fn submit_sync(&mut self, mut cmd: NvmeSqCmd) -> Result<u16, KernelVerdict> {
        if !self.online {
            return Err(KernelVerdict::ResourceUnavailable);
        }
        let cid = self.next_cid;
        self.next_cid = self.next_cid.wrapping_add(1);
        if self.next_cid == 0 {
            self.next_cid = 1;
        }
        cmd.cdw0 = (cmd.cdw0 & 0x0000_FFFF) | ((cid as u32) << 16);

        let sq_ptr = self.io_sq_va as *mut NvmeSqCmd;
        let cq_ptr = self.io_cq_va as *const NvmeCqSlot;
        let tail_idx = self.sq_tail as usize;
        if tail_idx >= NVME_PERSIST_QUEUE_DEPTH {
            self.sq_tail = 0;
        }

        let next_tail = ((self.sq_tail as usize + 1) % NVME_PERSIST_QUEUE_DEPTH) as u16;
        unsafe {
            core::ptr::write_volatile(sq_ptr.add(self.sq_tail as usize), cmd);
            self.sq_tail = next_tail;
            self.ring_sq_doorbell(next_tail);
        }

        let mut spins: u32 = 0;
        while spins < NVME_CQ_SPIN_LIMIT {
            let slot = unsafe { core::ptr::read_volatile(cq_ptr.add(self.cq_head as usize)) };
            if slot.phase_bit() == self.cq_phase {
                fence(Ordering::Acquire);
                let status = slot.status_field();
                let mut next_head = self.cq_head + 1;
                if (next_head as usize) >= NVME_PERSIST_QUEUE_DEPTH {
                    next_head = 0;
                    self.cq_phase ^= 1;
                }
                self.cq_head = next_head;
                unsafe {
                    self.ring_cq_doorbell(next_head);
                }
                self.last_nvme_status = status;
                if status != 0 {
                    return Err(KernelVerdict::ResourceUnavailable);
                }
                if slot.command_id() != cid {
                    return Err(KernelVerdict::CapSealMismatch);
                }
                return Ok(status);
            }
            spins += 1;
            core::hint::spin_loop();
        }
        Err(KernelVerdict::PulseTimeout)
    }

    #[inline]
    fn validate_lba_span(&self, start_lba: u64, block_count: u32) -> Result<(), KernelVerdict> {
        if block_count == 0 {
            return Err(KernelVerdict::ArenaOutOfBounds);
        }
        if self.ns_lba_count > 0 {
            let end_lba = start_lba
                .checked_add(block_count as u64)
                .ok_or(KernelVerdict::ArenaOutOfBounds)?;
            if end_lba > self.ns_lba_count {
                return Err(KernelVerdict::ArenaOutOfBounds);
            }
        }
        Ok(())
    }

    /// Executes hardware `NVME_OP_READ` (`0x02`) into granted DMA physical memory (`prp1_phys`).
    pub fn lba_load_dma(
        &mut self,
        start_lba: u64,
        block_count: u32,
        prp1_phys: u64,
        prp2_phys: u64,
    ) -> Result<(), KernelVerdict> {
        self.validate_lba_span(start_lba, block_count)?;
        if prp1_phys == 0 || (prp1_phys & 0xFFF) != 0 {
            return Err(KernelVerdict::ArenaOutOfBounds);
        }
        let mut cmd = NvmeSqCmd::ZERO;
        cmd.cdw0 = NVME_OP_READ as u32;
        cmd.nsid = self.nsid;
        cmd.prp1 = prp1_phys;
        cmd.prp2 = prp2_phys;
        cmd.cdw10 = start_lba as u32;
        cmd.cdw11 = (start_lba >> 32) as u32;
        cmd.cdw12 = block_count - 1;
        self.submit_sync(cmd)?;
        self.load_ops = self.load_ops.wrapping_add(block_count as u64);
        Ok(())
    }

    /// Executes hardware `NVME_OP_WRITE` (`0x01`) from granted DMA physical memory (`prp1_phys`).
    pub fn lba_store_dma(
        &mut self,
        start_lba: u64,
        block_count: u32,
        prp1_phys: u64,
        prp2_phys: u64,
    ) -> Result<(), KernelVerdict> {
        self.validate_lba_span(start_lba, block_count)?;
        if prp1_phys == 0 || (prp1_phys & 0xFFF) != 0 {
            return Err(KernelVerdict::ArenaOutOfBounds);
        }
        let mut cmd = NvmeSqCmd::ZERO;
        cmd.cdw0 = NVME_OP_WRITE as u32;
        cmd.nsid = self.nsid;
        cmd.prp1 = prp1_phys;
        cmd.prp2 = prp2_phys;
        cmd.cdw10 = start_lba as u32;
        cmd.cdw11 = (start_lba >> 32) as u32;
        cmd.cdw12 = block_count - 1;
        self.submit_sync(cmd)?;
        self.store_ops = self.store_ops.wrapping_add(block_count as u64);
        Ok(())
    }

    /// Executes hardware `NVME_OP_FLUSH` (`0x00`) to drain the NVMe volatile write cache
    /// onto persistent NAND/backing storage before committing alternate superblocks.
    pub fn flush_volatile_cache(&mut self) -> Result<(), KernelVerdict> {
        let mut cmd = NvmeSqCmd::ZERO;
        cmd.cdw0 = NVME_OP_FLUSH as u32;
        cmd.nsid = self.nsid;
        self.submit_sync(cmd)?;
        self.flush_ops = self.flush_ops.wrapping_add(1);
        Ok(())
    }

    /// Convenience helper: loads `blocks` sectors into the engine's DMA buffer and copies out.
    pub fn lba_load_into(&mut self, start_lba: u64, dst: &mut [u8]) -> Result<(), KernelVerdict> {
        let sec = self.sector_bytes;
        if dst.is_empty() || (dst.len() % sec) != 0 {
            return Err(KernelVerdict::ArenaOutOfBounds);
        }
        let mut done = 0usize;
        let max_chunk = self.dma_bytes.min(NVME_PRP1_PAGE_BYTES) & !(sec - 1);
        if max_chunk < sec {
            return Err(KernelVerdict::ArenaOutOfBounds);
        }
        while done < dst.len() {
            let chunk = (dst.len() - done).min(max_chunk);
            let blocks = (chunk / sec) as u32;
            let lba = start_lba
                .checked_add((done / sec) as u64)
                .ok_or(KernelVerdict::ArenaOutOfBounds)?;
            self.lba_load_dma(lba, blocks, self.dma_phys, 0)?;
            unsafe {
                core::ptr::copy_nonoverlapping(
                    self.dma_va as *const u8,
                    dst.as_mut_ptr().add(done),
                    chunk,
                );
            }
            done += chunk;
        }
        Ok(())
    }

    /// Convenience helper: copies `src` into the engine's DMA buffer and stores to `start_lba`.
    pub fn lba_store_from(&mut self, start_lba: u64, src: &[u8]) -> Result<(), KernelVerdict> {
        let sec = self.sector_bytes;
        if src.is_empty() || (src.len() % sec) != 0 {
            return Err(KernelVerdict::ArenaOutOfBounds);
        }
        let mut done = 0usize;
        let max_chunk = self.dma_bytes.min(NVME_PRP1_PAGE_BYTES) & !(sec - 1);
        if max_chunk < sec {
            return Err(KernelVerdict::ArenaOutOfBounds);
        }
        while done < src.len() {
            let chunk = (src.len() - done).min(max_chunk);
            let blocks = (chunk / sec) as u32;
            let lba = start_lba
                .checked_add((done / sec) as u64)
                .ok_or(KernelVerdict::ArenaOutOfBounds)?;
            unsafe {
                core::ptr::copy_nonoverlapping(
                    src.as_ptr().add(done),
                    self.dma_va as *mut u8,
                    chunk,
                );
            }
            fence(Ordering::Release);
            self.lba_store_dma(lba, blocks, self.dma_phys, 0)?;
            done += chunk;
        }
        Ok(())
    }

    /// Services a zero-copy conduit request emitted by `abantofs.adm`.
    pub fn handle_conduit_req(&mut self, req: &NvmeConduitReq) -> NvmeConduitAck {
        let mut ack = NvmeConduitAck {
            magic: NVME_CONDUIT_MAGIC,
            opcode: req.opcode,
            flags: 0,
            reserved: 0,
            seq_id: req.seq_id,
            completed_blocks: 0,
            nvme_status: 0,
            verdict_code: KernelVerdict::AkbOk.code(),
            total_lbas: self.ns_lba_count,
        };
        if !req.is_valid() {
            ack.verdict_code = KernelVerdict::InvalidVector.code();
            return ack;
        }
        let Some(op) = NvmeConduitOp::from_u8(req.opcode) else {
            ack.verdict_code = KernelVerdict::InvalidVector.code();
            return ack;
        };
        let result = match op {
            NvmeConduitOp::FlushCache => self.flush_volatile_cache(),
            NvmeConduitOp::LoadBlocks => {
                let prp1 = match self.dma_phys.checked_add(req.byte_offset) {
                    Some(v) => v,
                    None => {
                        ack.verdict_code = KernelVerdict::ArenaOutOfBounds.code();
                        return ack;
                    }
                };
                self.lba_load_dma(req.start_lba, req.block_count, prp1, 0)
            }
            NvmeConduitOp::StoreBlocks => {
                let prp1 = match self.dma_phys.checked_add(req.byte_offset) {
                    Some(v) => v,
                    None => {
                        ack.verdict_code = KernelVerdict::ArenaOutOfBounds.code();
                        return ack;
                    }
                };
                fence(Ordering::Release);
                self.lba_store_dma(req.start_lba, req.block_count, prp1, 0)
            }
            NvmeConduitOp::QueryGeometry => Ok(()),
        };
        match result {
            Ok(()) => {
                ack.completed_blocks = req.block_count;
                ack.nvme_status = self.last_nvme_status as u32;
                ack.verdict_code = KernelVerdict::AkbOk.code();
            }
            Err(v) => {
                ack.nvme_status = self.last_nvme_status as u32;
                ack.verdict_code = v.code();
            }
        }
        ack
    }
}
