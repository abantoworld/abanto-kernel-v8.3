//! ABANTO Persistent NVMe DMA Driver Module (`nvme.adm`, module_id = 218)
//!
//! 100% `#![no_std]`, strictly zero-heap Ring-3 `.adm` storage driver providing
//! power-fail-safe `NVME_OP_READ` (`0x02`), `NVME_OP_WRITE` (`0x01`), and
//! `NVME_OP_FLUSH` (`0x00`) services to `abantofs.adm` over zero-copy
//! `AbGrantForge` + `AbPulseEmit` sovereign conduits.

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

pub mod persist_io;

use abanto_abi::module_lifecycle::{BlockReadLbaFn, BlockWriteLbaFn, DriverContext};
use abanto_abi::nvme_conduit::{NvmeConduitAck, NvmeConduitReq, NVME_PERSIST_SECTOR_BYTES};
use abanto_abi::sovereign_call::{
    ab_console_write, ab_conduit_bind, ab_conduit_open, ab_exit, ab_pulse_emit, ab_pulse_harvest,
    KernelVerdict,
};
use abanto_abi::ABANTO_ABI_MAGIC;
use core::panic::PanicInfo;
use persist_io::NvmePersistEngine;

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    ab_exit(KernelVerdict::DomainQuarantined.code() as u64);
}

type AdmFn = extern "C" fn(*mut DriverContext) -> i64;

#[used]
#[link_section = ".adm_exports"]
static ADM_EXPORTS: [AdmFn; 2] = [module_init, module_unload];

const NVME_REG_CAP: usize = 0x00;
const NVME_REG_CSTS: usize = 0x1C;
const NVME_IO_SQ_OFFSET: u64 = 0x0000;
const NVME_IO_CQ_OFFSET: u64 = 0x1000;
const NVME_DATA_DMA_OFFSET: u64 = 0x2000;
const NVME_DATA_DMA_BYTES: usize = 4096;
const NVME_DEFAULT_SECTORS: u64 = 32_768; // 16 MiB persistent backing image

static mut NVME_ENGINE: NvmePersistEngine = NvmePersistEngine::EMPTY;
static mut NVME_CONDUIT_ID: u64 = 0;

extern "C" fn nvme_lba_load_cb(lba: u64, count: u16, out_buf: *mut u8) -> i32 {
    if out_buf.is_null() || count == 0 {
        return KernelVerdict::ArenaOutOfBounds.code() as i32;
    }
    let Some(byte_len) = (count as usize).checked_mul(NVME_PERSIST_SECTOR_BYTES) else {
        return KernelVerdict::ArenaOutOfBounds.code() as i32;
    };
    let eng = unsafe { &mut *core::ptr::addr_of_mut!(NVME_ENGINE) };
    let dst = unsafe { core::slice::from_raw_parts_mut(out_buf, byte_len) };
    match eng.lba_load_into(lba, dst) {
        Ok(()) => KernelVerdict::AkbOk.code() as i32,
        Err(v) => v.code() as i32,
    }
}

extern "C" fn nvme_lba_store_cb(lba: u64, count: u16, in_buf: *const u8) -> i32 {
    if in_buf.is_null() || count == 0 {
        return KernelVerdict::ArenaOutOfBounds.code() as i32;
    }
    let Some(byte_len) = (count as usize).checked_mul(NVME_PERSIST_SECTOR_BYTES) else {
        return KernelVerdict::ArenaOutOfBounds.code() as i32;
    };
    let eng = unsafe { &mut *core::ptr::addr_of_mut!(NVME_ENGINE) };
    let src = unsafe { core::slice::from_raw_parts(in_buf, byte_len) };
    match eng.lba_store_from(lba, src) {
        Ok(()) => KernelVerdict::AkbOk.code() as i32,
        Err(v) => v.code() as i32,
    }
}

/// Polls one pending zero-copy conduit frame from `abantofs.adm`, executes it on
/// `NvmePersistEngine`, and emits an `NvmeConduitAck` pulse back to the caller.
pub fn service_one_conduit_pulse() -> KernelVerdict {
    let conduit_id = unsafe { core::ptr::read_volatile(core::ptr::addr_of!(NVME_CONDUIT_ID)) };
    if conduit_id == 0 {
        return KernelVerdict::ConduitExhausted;
    }
    let mut req = NvmeConduitReq::EMPTY;
    let got = ab_pulse_harvest(
        conduit_id,
        &mut req as *mut NvmeConduitReq as u64,
        core::mem::size_of::<NvmeConduitReq>() as u64,
    );
    if got <= 0 {
        return KernelVerdict::PulseTimeout;
    }
    let eng = unsafe { &mut *core::ptr::addr_of_mut!(NVME_ENGINE) };
    let ack: NvmeConduitAck = eng.handle_conduit_req(&req);
    let _ = ab_pulse_emit(
        conduit_id,
        &ack as *const NvmeConduitAck as u64,
        core::mem::size_of::<NvmeConduitAck>() as u64,
    );
    KernelVerdict::from_i64(ack.verdict_code)
}

#[no_mangle]
#[link_section = ".text.module_init"]
pub extern "C" fn module_init(ctx: *mut DriverContext) -> i64 {
    if ctx.is_null() {
        return KernelVerdict::ArenaOutOfBounds.code();
    }
    let d = unsafe { &mut *ctx };
    if d.abi_magic != ABANTO_ABI_MAGIC {
        return KernelVerdict::CapSealMismatch.code();
    }

    d.driver_rev = 1;
    d.status_flags = 0x1;

    let mmio_va = if d.mmio_cap.is_valid() {
        d.mmio_cap.base_vaddr
    } else {
        0
    };
    let dma_va = if d.dma_cap.is_valid() {
        d.dma_cap.base_vaddr
    } else {
        0
    };
    let dma_phys = d.dma_phys;

    if mmio_va == 0 || dma_va == 0 || dma_phys == 0 {
        let _ = ab_console_write(
            d.console_cap.handle,
            b"[ADM:nvme] Missing BAR0 MMIO or DMA arena capability; standby mode.\n",
        );
        return KernelVerdict::ResourceUnavailable.code();
    }

    let (doorbell_stride, csts_ready) = unsafe {
        let cap_lo = core::ptr::read_volatile((mmio_va + NVME_REG_CAP as u64) as *const u32) as u64;
        let cap_hi =
            core::ptr::read_volatile((mmio_va + (NVME_REG_CAP + 4) as u64) as *const u32) as u64;
        let cap = cap_lo | (cap_hi << 32);
        let dstrd = ((cap >> 32) & 0xF) as u32;
        let csts = core::ptr::read_volatile((mmio_va + NVME_REG_CSTS as u64) as *const u32);
        (4usize << dstrd, (csts & 1) != 0)
    };

    let eng = unsafe { &mut *core::ptr::addr_of_mut!(NVME_ENGINE) };
    if let Err(v) = eng.configure(
        mmio_va,
        doorbell_stride,
        dma_va + NVME_IO_SQ_OFFSET,
        dma_phys + NVME_IO_SQ_OFFSET,
        dma_va + NVME_IO_CQ_OFFSET,
        dma_phys + NVME_IO_CQ_OFFSET,
        dma_va + NVME_DATA_DMA_OFFSET,
        dma_phys + NVME_DATA_DMA_OFFSET,
        NVME_DATA_DMA_BYTES,
        1,
        NVME_DEFAULT_SECTORS,
        NVME_PERSIST_SECTOR_BYTES,
    ) {
        return v.code();
    }

    if !csts_ready {
        eng.online = false;
        let _ = ab_console_write(
            d.console_cap.handle,
            b"[ADM:nvme] NVMe controller CSTS.RDY=0; awaiting Ring-0 enable.\n",
        );
        return KernelVerdict::ResourceUnavailable.code();
    }

    let grant_id = match eng.forge_dma_grant(0) {
        Ok(gid) => gid,
        Err(v) => return v.code(),
    };

    let cid = ab_conduit_open(0, core::mem::size_of::<NvmeConduitReq>() as u64, 0);
    if cid > 0 {
        let cid_u64 = cid as u64;
        let _ = ab_conduit_bind(cid_u64, grant_id, 0);
        unsafe {
            core::ptr::write_volatile(core::ptr::addr_of_mut!(NVME_CONDUIT_ID), cid_u64);
        }
    }

    let load_cb: BlockReadLbaFn = nvme_lba_load_cb;
    let store_cb: BlockWriteLbaFn = nvme_lba_store_cb;
    d.register_block_device(Some(load_cb), Some(store_cb), eng.ns_lba_count);
    d.status_flags |= 0x2;

    let _ = ab_console_write(
        d.console_cap.handle,
        b"[ADM:nvme] NVMe persist I/O engine online (READ=0x02 WRITE=0x01 FLUSH=0x00, grant+conduit active).\n",
    );
    KernelVerdict::AkbOk.code()
}

#[no_mangle]
#[link_section = ".text.module_unload"]
pub extern "C" fn module_unload(ctx: *mut DriverContext) -> i64 {
    if ctx.is_null() {
        return KernelVerdict::ArenaOutOfBounds.code();
    }
    let eng = unsafe { &mut *core::ptr::addr_of_mut!(NVME_ENGINE) };
    let _ = eng.flush_volatile_cache();
    let _ = eng.reclaim_dma_grant();
    eng.online = false;

    let d = unsafe { &mut *ctx };
    d.status_flags = 0;
    d.block_read_lba = None;
    d.block_write_lba = None;
    let _ = ab_console_write(
        d.console_cap.handle,
        b"[ADM:nvme] NVMe persist cache drained, grant reclaimed, driver unloaded.\n",
    );
    KernelVerdict::AkbOk.code()
}
