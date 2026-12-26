//! Power-Fail-Safe Dual-Superblock Copy-on-Write Vault (`crates/abantofs-v24/src/cow_vault.rs`)
//!
//! 100% `#![no_std]`, strictly zero-heap, zero POSIX symbols (`KernelVerdict`,
//! `AbGrantForge`, `AbPulseEmit`, `AbPulseHarvest`).
//!
//! Implements:
//! - Dual alternating superblocks at `SUPERBLOCK_A_LBA = 2` and `SUPERBLOCK_B_LBA = 3`
//! - Monotonic Copy-on-Write extent allocation (`next_free_lba`, never overwrites live data)
//! - Dual integrity checksums (FNV-1a 64-bit + SHA3-256) on both superblocks and payloads
//! - `recover_latest_valid` mount-time crash recovery across reboots
//! - Strict 4-step `atomic_vault_store` commit sequence:
//!   1. Store payload data to fresh CoW sectors (`next_free_lba`)
//!   2. Emit `NVME_OP_FLUSH` (`0x00`) over zero-copy conduit to drain volatile write cache
//!   3. Store updated superblock to the alternate slot (`2` <-> `3`)
//!   4. Emit `NVME_OP_FLUSH` (`0x00`) to commit the alternate superblock durably

use crate::afs::security::sha3_256;
use abanto_abi::grant::{GrantCreateRequest, GRANT_FLAG_NO_CACHE, GRANT_PERM_RW, GRANT_PEER_ANY_ADM};
use abanto_abi::module_format::fnv1a_64;
use abanto_abi::nvme_conduit::{
    NvmeConduitAck, NvmeConduitReq, NVME_CONDUIT_MAGIC, NVME_OP_FLUSH, NVME_OP_READ,
    NVME_OP_WRITE, NVME_PERSIST_SECTOR_BYTES,
};
use abanto_abi::sovereign_call::{
    ab_conduit_bind, ab_conduit_open, ab_conduit_seal, ab_grant_forge, ab_grant_reclaim,
    ab_pulse_emit, ab_pulse_harvest, KernelVerdict,
};
use core::sync::atomic::{fence, Ordering};

/// Primary superblock slot A LBA.
pub const SUPERBLOCK_A_LBA: u64 = 2;
/// Alternate superblock slot B LBA.
pub const SUPERBLOCK_B_LBA: u64 = 3;
/// First Copy-on-Write payload sector (strictly past both superblocks and reserved header).
pub const VAULT_DATA_START_LBA: u64 = 16;

/// Little-endian signature `"TNBA_VLT"`.
pub const VAULT_MAGIC: u64 = 0x544C_565F_4142_4E54;
/// On-disk vault format revision.
pub const VAULT_VERSION: u32 = 1;
/// Canonical sector stride.
pub const VAULT_SECTOR_BYTES: usize = NVME_PERSIST_SECTOR_BYTES;
/// Maximum payload bytes accepted by a single atomic vault store (64 KiB, 128 sectors).
pub const VAULT_MAX_PAYLOAD_BYTES: usize = 64 * 1024;
/// Fixed transfer window size granted zero-copy to `nvme.adm` (4 KiB frame).
pub const VAULT_GRANT_WINDOW_BYTES: usize = 4096;

/// Flag set once at least one generation has been committed.
pub const VAULT_FLAG_COMMITTED: u32 = 1 << 0;

/// Fixed 512-byte serialized superblock offsets.
const OFF_MAGIC: usize = 0;
const OFF_VERSION: usize = 8;
const OFF_FLAGS: usize = 12;
const OFF_GENERATION: usize = 16;
const OFF_NEXT_FREE_LBA: usize = 24;
const OFF_ACTIVE_SLOT_LBA: usize = 32;
const OFF_DATA_LBA: usize = 40;
const OFF_DATA_BYTES: usize = 48;
const OFF_DATA_SECTORS: usize = 56;
const OFF_ENTRY_COUNT: usize = 60;
const OFF_DATA_FNV64: usize = 64;
const OFF_DATA_SHA3: usize = 72;
const OFF_SB_FNV64: usize = 104;
const OFF_SB_SHA3: usize = 112;

#[inline]
fn put_u32_le(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

#[inline]
fn put_u64_le(buf: &mut [u8], off: usize, v: u64) {
    buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

#[inline]
fn get_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

#[inline]
fn get_u64_le(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

#[inline]
fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff: u8 = 0;
    let mut i = 0usize;
    while i < 32 {
        diff |= a[i] ^ b[i];
        i += 1;
    }
    diff == 0
}

/// On-disk dual-superblock metadata record protected by both FNV-1a 64-bit and SHA3-256.
#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct VaultSuperblock {
    pub magic: u64,
    pub version: u32,
    pub flags: u32,
    pub generation: u64,
    pub next_free_lba: u64,
    pub active_slot_lba: u64,
    pub data_lba: u64,
    pub data_bytes: u64,
    pub data_sectors: u32,
    pub entry_count: u32,
    pub data_fnv64: u64,
    pub data_sha3_256: [u8; 32],
    pub sb_fnv64: u64,
    pub sb_sha3_256: [u8; 32],
}

impl VaultSuperblock {
    pub const EMPTY: Self = Self {
        magic: VAULT_MAGIC,
        version: VAULT_VERSION,
        flags: 0,
        generation: 0,
        next_free_lba: VAULT_DATA_START_LBA,
        active_slot_lba: SUPERBLOCK_B_LBA,
        data_lba: 0,
        data_bytes: 0,
        data_sectors: 0,
        entry_count: 0,
        data_fnv64: 0,
        data_sha3_256: [0u8; 32],
        sb_fnv64: 0,
        sb_sha3_256: [0u8; 32],
    };

    /// Returns the alternate superblock slot (`2` -> `3`, `3` -> `2`).
    #[inline]
    pub const fn alternate_slot_lba(&self) -> u64 {
        if self.active_slot_lba == SUPERBLOCK_A_LBA {
            SUPERBLOCK_B_LBA
        } else {
            SUPERBLOCK_A_LBA
        }
    }

    /// Serializes and seals the superblock into an exact 512-byte sector image.
    pub fn encode_sealed(&mut self) -> [u8; VAULT_SECTOR_BYTES] {
        let mut raw = [0u8; VAULT_SECTOR_BYTES];
        put_u64_le(&mut raw, OFF_MAGIC, self.magic);
        put_u32_le(&mut raw, OFF_VERSION, self.version);
        put_u32_le(&mut raw, OFF_FLAGS, self.flags);
        put_u64_le(&mut raw, OFF_GENERATION, self.generation);
        put_u64_le(&mut raw, OFF_NEXT_FREE_LBA, self.next_free_lba);
        put_u64_le(&mut raw, OFF_ACTIVE_SLOT_LBA, self.active_slot_lba);
        put_u64_le(&mut raw, OFF_DATA_LBA, self.data_lba);
        put_u64_le(&mut raw, OFF_DATA_BYTES, self.data_bytes);
        put_u32_le(&mut raw, OFF_DATA_SECTORS, self.data_sectors);
        put_u32_le(&mut raw, OFF_ENTRY_COUNT, self.entry_count);
        put_u64_le(&mut raw, OFF_DATA_FNV64, self.data_fnv64);
        raw[OFF_DATA_SHA3..OFF_DATA_SHA3 + 32].copy_from_slice(&self.data_sha3_256);

        let fnv = fnv1a_64(&raw[..OFF_SB_FNV64]);
        put_u64_le(&mut raw, OFF_SB_FNV64, fnv);
        let digest = sha3_256(&raw[..OFF_SB_SHA3]);
        raw[OFF_SB_SHA3..OFF_SB_SHA3 + 32].copy_from_slice(&digest);

        self.sb_fnv64 = fnv;
        self.sb_sha3_256 = digest;
        raw
    }

    /// Decodes and cryptographically verifies a 512-byte superblock sector.
    pub fn decode_verified(raw: &[u8; VAULT_SECTOR_BYTES], expected_slot_lba: u64) -> Result<Self, KernelVerdict> {
        let magic = get_u64_le(raw, OFF_MAGIC);
        let version = get_u32_le(raw, OFF_VERSION);
        if magic != VAULT_MAGIC || version != VAULT_VERSION {
            return Err(KernelVerdict::ArtifactRejected);
        }

        let stored_fnv = get_u64_le(raw, OFF_SB_FNV64);
        let calc_fnv = fnv1a_64(&raw[..OFF_SB_FNV64]);
        if stored_fnv != calc_fnv {
            return Err(KernelVerdict::ArtifactRejected);
        }

        let mut stored_sha3 = [0u8; 32];
        stored_sha3.copy_from_slice(&raw[OFF_SB_SHA3..OFF_SB_SHA3 + 32]);
        let calc_sha3 = sha3_256(&raw[..OFF_SB_SHA3]);
        if !constant_time_eq_32(&stored_sha3, &calc_sha3) {
            return Err(KernelVerdict::ArtifactRejected);
        }

        let active_slot = get_u64_le(raw, OFF_ACTIVE_SLOT_LBA);
        if active_slot != expected_slot_lba
            || (active_slot != SUPERBLOCK_A_LBA && active_slot != SUPERBLOCK_B_LBA)
        {
            return Err(KernelVerdict::ArtifactRejected);
        }

        let next_free_lba = get_u64_le(raw, OFF_NEXT_FREE_LBA);
        if next_free_lba < VAULT_DATA_START_LBA {
            return Err(KernelVerdict::ArenaOutOfBounds);
        }

        let mut data_sha3 = [0u8; 32];
        data_sha3.copy_from_slice(&raw[OFF_DATA_SHA3..OFF_DATA_SHA3 + 32]);

        Ok(Self {
            magic,
            version,
            flags: get_u32_le(raw, OFF_FLAGS),
            generation: get_u64_le(raw, OFF_GENERATION),
            next_free_lba,
            active_slot_lba: active_slot,
            data_lba: get_u64_le(raw, OFF_DATA_LBA),
            data_bytes: get_u64_le(raw, OFF_DATA_BYTES),
            data_sectors: get_u32_le(raw, OFF_DATA_SECTORS),
            entry_count: get_u32_le(raw, OFF_ENTRY_COUNT),
            data_fnv64: get_u64_le(raw, OFF_DATA_FNV64),
            data_sha3_256: data_sha3,
            sb_fnv64: stored_fnv,
            sb_sha3_256: stored_sha3,
        })
    }
}

/// Abstract sector transport decoupling `CowVault` from Ring-0 filesystem services.
pub trait VaultConduitTransport {
    fn load_sector(&mut self, lba: u64, dst: &mut [u8; VAULT_SECTOR_BYTES]) -> Result<(), KernelVerdict>;
    fn store_sector(&mut self, lba: u64, src: &[u8; VAULT_SECTOR_BYTES]) -> Result<(), KernelVerdict>;
    fn flush_barrier(&mut self) -> Result<(), KernelVerdict>;
}

/// Page-aligned zero-copy shared window in `.bss` granted to `nvme.adm`.
#[repr(C, align(4096))]
pub struct VaultSharedWindow {
    pub bytes: [u8; VAULT_GRANT_WINDOW_BYTES],
}

static mut VAULT_SHARED_WINDOW: VaultSharedWindow = VaultSharedWindow {
    bytes: [0u8; VAULT_GRANT_WINDOW_BYTES],
};

/// Zero-copy sovereign conduit connecting `abantofs.adm` directly to `nvme.adm`
/// via `AbGrantForge` + `AbPulseEmit` / `AbPulseHarvest` (zero Ring-0 FS calls).
pub struct SovereignNvmeConduit {
    pub conduit_id: u64,
    pub grant_id: u64,
    pub peer_domain: u64,
    pub nsid: u32,
    pub next_seq: u64,
    pub bound: bool,
}

impl SovereignNvmeConduit {
    pub const UNBOUND: Self = Self {
        conduit_id: 0,
        grant_id: 0,
        peer_domain: 0,
        nsid: 1,
        next_seq: 1,
        bound: false,
    };

    /// Forges a zero-copy page grant over the static `.bss` window and binds a conduit to `nvme.adm`.
    pub fn bind_peer(peer_domain: u64, nsid: u32) -> Result<Self, KernelVerdict> {
        let win_va = core::ptr::addr_of_mut!(VAULT_SHARED_WINDOW) as u64;
        let mut grant_req = GrantCreateRequest::new(
            win_va,
            VAULT_GRANT_WINDOW_BYTES as u64,
            if peer_domain == 0 { GRANT_PEER_ANY_ADM } else { peer_domain },
            GRANT_PERM_RW,
            GRANT_FLAG_NO_CACHE,
        );
        let grc = ab_grant_forge(&mut grant_req);
        if grc < 0 {
            return Err(KernelVerdict::from_i64(grc));
        }
        let grant_id = if grant_req.out_grant_id != 0 {
            grant_req.out_grant_id
        } else {
            grc as u64
        };

        let crc = ab_conduit_open(
            peer_domain,
            core::mem::size_of::<NvmeConduitReq>() as u64,
            0,
        );
        if crc <= 0 {
            let _ = ab_grant_reclaim(grant_id);
            return Err(if crc < 0 {
                KernelVerdict::from_i64(crc)
            } else {
                KernelVerdict::ConduitExhausted
            });
        }
        let conduit_id = crc as u64;
        let brc = ab_conduit_bind(conduit_id, grant_id, peer_domain);
        if brc < 0 {
            let _ = ab_conduit_seal(conduit_id);
            let _ = ab_grant_reclaim(grant_id);
            return Err(KernelVerdict::from_i64(brc));
        }

        Ok(Self {
            conduit_id,
            grant_id,
            peer_domain,
            nsid: nsid.max(1),
            next_seq: 1,
            bound: true,
        })
    }

    fn exchange_pulse(&mut self, opcode: u8, lba: u64, blocks: u32) -> Result<NvmeConduitAck, KernelVerdict> {
        if !self.bound || self.conduit_id == 0 {
            return Err(KernelVerdict::ConduitExhausted);
        }
        let seq_id = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1).max(1);

        let req = NvmeConduitReq {
            magic: NVME_CONDUIT_MAGIC,
            opcode,
            flags: 0,
            reserved: 0,
            seq_id,
            nsid: self.nsid,
            block_count: blocks,
            start_lba: lba,
            grant_id: self.grant_id,
            byte_offset: 0,
            byte_len: (blocks as u64) * (VAULT_SECTOR_BYTES as u64),
            total_lbas: 0,
            verdict_code: 0,
        };

        fence(Ordering::Release);
        let emit_rc = ab_pulse_emit(
            self.conduit_id,
            &req as *const NvmeConduitReq as u64,
            core::mem::size_of::<NvmeConduitReq>() as u64,
        );
        if emit_rc < 0 {
            return Err(KernelVerdict::from_i64(emit_rc));
        }

        let mut ack = NvmeConduitAck::EMPTY;
        let harvest_rc = ab_pulse_harvest(
            self.conduit_id,
            &mut ack as *mut NvmeConduitAck as u64,
            core::mem::size_of::<NvmeConduitAck>() as u64,
        );
        if harvest_rc < 0 {
            return Err(KernelVerdict::from_i64(harvest_rc));
        }
        fence(Ordering::Acquire);
        let verdict = KernelVerdict::from_i64(ack.verdict_code);
        if !verdict.is_ok() {
            return Err(verdict);
        }
        Ok(ack)
    }

    pub fn release(&mut self) {
        if self.conduit_id != 0 {
            let _ = ab_conduit_seal(self.conduit_id);
            self.conduit_id = 0;
        }
        if self.grant_id != 0 {
            let _ = ab_grant_reclaim(self.grant_id);
            self.grant_id = 0;
        }
        self.bound = false;
    }
}

impl VaultConduitTransport for SovereignNvmeConduit {
    fn load_sector(&mut self, lba: u64, dst: &mut [u8; VAULT_SECTOR_BYTES]) -> Result<(), KernelVerdict> {
        let _ = self.exchange_pulse(NVME_OP_READ, lba, 1)?;
        unsafe {
            let win = &*core::ptr::addr_of!(VAULT_SHARED_WINDOW);
            dst.copy_from_slice(&win.bytes[..VAULT_SECTOR_BYTES]);
        }
        Ok(())
    }

    fn store_sector(&mut self, lba: u64, src: &[u8; VAULT_SECTOR_BYTES]) -> Result<(), KernelVerdict> {
        unsafe {
            let win = &mut *core::ptr::addr_of_mut!(VAULT_SHARED_WINDOW);
            win.bytes[..VAULT_SECTOR_BYTES].copy_from_slice(src);
        }
        fence(Ordering::Release);
        let _ = self.exchange_pulse(NVME_OP_WRITE, lba, 1)?;
        Ok(())
    }

    fn flush_barrier(&mut self) -> Result<(), KernelVerdict> {
        let _ = self.exchange_pulse(NVME_OP_FLUSH, 0, 0)?;
        Ok(())
    }
}

/// Power-fail-safe dual-superblock Copy-on-Write persistence vault.
#[derive(Copy, Clone, Debug)]
pub struct CowVault {
    pub active: VaultSuperblock,
    pub recovered_from_alt: bool,
    pub commit_count: u64,
}

impl CowVault {
    pub const EMPTY: Self = Self {
        active: VaultSuperblock::EMPTY,
        recovered_from_alt: false,
        commit_count: 0,
    };

    /// Mount-time recovery scanning both `SUPERBLOCK_A_LBA (2)` and `SUPERBLOCK_B_LBA (3)`.
    ///
    /// - If both pass magic, version, FNV-1a, and SHA3-256 checks, selects the higher `generation`.
    /// - If only one is valid (power loss mid-superblock-store), recovers from the intact slot.
    /// - If neither is valid (fresh blank disk), starts a clean generation-0 vault.
    pub fn recover_latest_valid<T: VaultConduitTransport>(
        transport: &mut T,
    ) -> Result<Self, KernelVerdict> {
        let mut raw_a = [0u8; VAULT_SECTOR_BYTES];
        let mut raw_b = [0u8; VAULT_SECTOR_BYTES];
        let sb_a = match transport.load_sector(SUPERBLOCK_A_LBA, &mut raw_a) {
            Ok(()) => VaultSuperblock::decode_verified(&raw_a, SUPERBLOCK_A_LBA).ok(),
            Err(_) => None,
        };
        let sb_b = match transport.load_sector(SUPERBLOCK_B_LBA, &mut raw_b) {
            Ok(()) => VaultSuperblock::decode_verified(&raw_b, SUPERBLOCK_B_LBA).ok(),
            Err(_) => None,
        };

        match (sb_a, sb_b) {
            (Some(a), Some(b)) => {
                if b.generation >= a.generation {
                    Ok(Self {
                        active: b,
                        recovered_from_alt: true,
                        commit_count: b.generation,
                    })
                } else {
                    Ok(Self {
                        active: a,
                        recovered_from_alt: false,
                        commit_count: a.generation,
                    })
                }
            }
            (Some(a), None) => Ok(Self {
                active: a,
                recovered_from_alt: false,
                commit_count: a.generation,
            }),
            (None, Some(b)) => Ok(Self {
                active: b,
                recovered_from_alt: true,
                commit_count: b.generation,
            }),
            (None, None) => {
                let mut sb_a = VaultSuperblock {
                    magic: VAULT_MAGIC,
                    version: VAULT_VERSION,
                    flags: VAULT_FLAG_COMMITTED,
                    generation: 0,
                    next_free_lba: VAULT_DATA_START_LBA,
                    active_slot_lba: SUPERBLOCK_A_LBA,
                    data_lba: 0,
                    data_bytes: 0,
                    data_sectors: 0,
                    entry_count: 0,
                    data_fnv64: 0,
                    data_sha3_256: [0u8; 32],
                    sb_fnv64: 0,
                    sb_sha3_256: [0u8; 32],
                };
                let mut sb_b = VaultSuperblock {
                    active_slot_lba: SUPERBLOCK_B_LBA,
                    ..sb_a
                };
                let raw_a = sb_a.encode_sealed();
                let raw_b = sb_b.encode_sealed();
                transport.store_sector(SUPERBLOCK_A_LBA, &raw_a)?;
                transport.store_sector(SUPERBLOCK_B_LBA, &raw_b)?;
                transport.flush_barrier()?;
                Ok(Self {
                    active: sb_b,
                    recovered_from_alt: false,
                    commit_count: 0,
                })
            }
        }
    }

    /// Strict 4-step power-fail-safe atomic Copy-on-Write store:
    /// 1. Write payload sectors to fresh CoW LBAs starting at `next_free_lba`.
    /// 2. Issue `NVME_OP_FLUSH` (`0x00`) so data is durable before metadata points to it.
    /// 3. Write updated superblock to the alternate slot (`SUPERBLOCK_A_LBA` <-> `SUPERBLOCK_B_LBA`).
    /// 4. Issue `NVME_OP_FLUSH` (`0x00`) to commit the alternate superblock durably.
    pub fn atomic_vault_store<T: VaultConduitTransport>(
        &mut self,
        transport: &mut T,
        payload: &[u8],
    ) -> Result<u64, KernelVerdict> {
        if payload.is_empty() || payload.len() > VAULT_MAX_PAYLOAD_BYTES {
            return Err(KernelVerdict::ArenaOutOfBounds);
        }

        let sectors = ((payload.len() + VAULT_SECTOR_BYTES - 1) / VAULT_SECTOR_BYTES) as u32;
        let target_lba = self.active.next_free_lba.max(VAULT_DATA_START_LBA);
        let next_free_lba = target_lba
            .checked_add(sectors as u64)
            .ok_or(KernelVerdict::ArenaOutOfBounds)?;

        // Step 1: Write payload sectors into fresh CoW extent (previous data stays intact).
        let mut s: u32 = 0;
        while s < sectors {
            let mut sector = [0u8; VAULT_SECTOR_BYTES];
            let start = (s as usize) * VAULT_SECTOR_BYTES;
            let end = (start + VAULT_SECTOR_BYTES).min(payload.len());
            if start < payload.len() {
                sector[..end - start].copy_from_slice(&payload[start..end]);
            }
            transport.store_sector(target_lba + s as u64, &sector)?;
            s += 1;
        }

        // Step 2: Drain NVMe volatile write cache so payload is durable before superblock swap.
        transport.flush_barrier()?;

        // Step 3: Build & store updated superblock into the alternate slot (A <-> B).
        let alt_slot = self.active.alternate_slot_lba();
        let new_gen = self.active.generation.checked_add(1).ok_or(KernelVerdict::ArenaOutOfBounds)?;
        let mut next_sb = VaultSuperblock {
            magic: VAULT_MAGIC,
            version: VAULT_VERSION,
            flags: VAULT_FLAG_COMMITTED,
            generation: new_gen,
            next_free_lba,
            active_slot_lba: alt_slot,
            data_lba: target_lba,
            data_bytes: payload.len() as u64,
            data_sectors: sectors,
            entry_count: self.active.entry_count.saturating_add(1),
            data_fnv64: fnv1a_64(payload),
            data_sha3_256: sha3_256(payload),
            sb_fnv64: 0,
            sb_sha3_256: [0u8; 32],
        };
        let encoded = next_sb.encode_sealed();
        transport.store_sector(alt_slot, &encoded)?;

        // Step 4: Drain NVMe volatile write cache so the alternate superblock is durable.
        transport.flush_barrier()?;

        self.active = next_sb;
        self.commit_count = new_gen;
        Ok(new_gen)
    }

    /// Loads the latest committed payload and verifies both FNV-1a 64-bit and SHA3-256 digests.
    pub fn load_latest_payload<T: VaultConduitTransport>(
        &self,
        transport: &mut T,
        out_buf: &mut [u8],
    ) -> Result<usize, KernelVerdict> {
        if (self.active.flags & VAULT_FLAG_COMMITTED) == 0 || self.active.data_bytes == 0 {
            return Ok(0);
        }
        let len = self.active.data_bytes as usize;
        if len > out_buf.len() || len > VAULT_MAX_PAYLOAD_BYTES {
            return Err(KernelVerdict::ArenaOutOfBounds);
        }

        let sectors = self.active.data_sectors;
        let mut s: u32 = 0;
        let mut written = 0usize;
        while s < sectors && written < len {
            let mut sector = [0u8; VAULT_SECTOR_BYTES];
            transport.load_sector(self.active.data_lba + s as u64, &mut sector)?;
            let take = (len - written).min(VAULT_SECTOR_BYTES);
            out_buf[written..written + take].copy_from_slice(&sector[..take]);
            written += take;
            s += 1;
        }

        let view = &out_buf[..len];
        if fnv1a_64(view) != self.active.data_fnv64 {
            return Err(KernelVerdict::ArtifactRejected);
        }
        let digest = sha3_256(view);
        if !constant_time_eq_32(&digest, &self.active.data_sha3_256) {
            return Err(KernelVerdict::ArtifactRejected);
        }
        Ok(len)
    }
}
