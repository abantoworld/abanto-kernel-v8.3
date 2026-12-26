//! Sovereign Zero-Copy NVMe Conduit Wire Contract (`abanto-abi::nvme_conduit`)
//!
//! Pure `#![no_std]`, zero-heap message contract shared between `abantofs.adm`
//! (CoW Vault storage service) and `nvme.adm` (isolated Ring-3 NVMe DMA driver)
//! via `AbGrantForge` + `AbPulseEmit` / `AbPulseHarvest`. Zero POSIX symbols.

/// Reserved module identifier for the persistent NVMe DMA driver (`nvme.adm`).
pub const ADM_ID_NVME: u16 = 218;

/// NVMe I/O Submission Queue opcodes (NVMe 1.4 / 2.0 specification).
pub const NVME_OP_FLUSH: u8 = 0x00;
pub const NVME_OP_WRITE: u8 = 0x01;
pub const NVME_OP_READ: u8 = 0x02;

/// Canonical 512-byte sector stride for persistent vault storage.
pub const NVME_PERSIST_SECTOR_BYTES: usize = 512;

/// Magic tag `"NVMC"` for zero-copy NVMe conduit frames.
pub const NVME_CONDUIT_MAGIC: u32 = 0x4E56_4D43;

/// Sovereign command verbs sent over the `abantofs.adm` <-> `nvme.adm` conduit.
#[repr(u8)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum NvmeConduitOp {
    FlushCache = NVME_OP_FLUSH,
    StoreBlocks = NVME_OP_WRITE,
    LoadBlocks = NVME_OP_READ,
    QueryGeometry = 0x10,
}

impl NvmeConduitOp {
    #[inline]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            NVME_OP_FLUSH => Some(Self::FlushCache),
            NVME_OP_WRITE => Some(Self::StoreBlocks),
            NVME_OP_READ => Some(Self::LoadBlocks),
            0x10 => Some(Self::QueryGeometry),
            _ => None,
        }
    }
}

/// Zero-copy request header placed at the head of a forged grant window or pulse frame.
#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct NvmeConduitReq {
    pub magic: u32,
    pub opcode: u8,
    pub flags: u8,
    pub reserved: u16,
    pub seq_id: u64,
    pub nsid: u32,
    pub block_count: u32,
    pub start_lba: u64,
    pub grant_id: u64,
    pub byte_offset: u64,
    pub byte_len: u64,
    pub total_lbas: u64,
    pub verdict_code: i64,
}

impl NvmeConduitReq {
    pub const EMPTY: Self = Self {
        magic: NVME_CONDUIT_MAGIC,
        opcode: NVME_OP_FLUSH,
        flags: 0,
        reserved: 0,
        seq_id: 0,
        nsid: 1,
        block_count: 0,
        start_lba: 0,
        grant_id: 0,
        byte_offset: 0,
        byte_len: 0,
        total_lbas: 0,
        verdict_code: 0,
    };

    #[inline]
    pub const fn is_valid(&self) -> bool {
        self.magic == NVME_CONDUIT_MAGIC && NvmeConduitOp::from_u8(self.opcode).is_some()
    }
}

/// Compact completion acknowledgment emitted back across the conduit.
#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct NvmeConduitAck {
    pub magic: u32,
    pub opcode: u8,
    pub flags: u8,
    pub reserved: u16,
    pub seq_id: u64,
    pub completed_blocks: u32,
    pub nvme_status: u32,
    pub verdict_code: i64,
    pub total_lbas: u64,
}

impl NvmeConduitAck {
    pub const EMPTY: Self = Self {
        magic: NVME_CONDUIT_MAGIC,
        opcode: NVME_OP_FLUSH,
        flags: 0,
        reserved: 0,
        seq_id: 0,
        completed_blocks: 0,
        nvme_status: 0,
        verdict_code: 0,
        total_lbas: 0,
    };
}
