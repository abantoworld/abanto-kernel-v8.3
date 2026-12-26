//! Zero-Copy Capability Grant Table (`crates/abanto-kernel/src/proc/grant.rs`)
//!
//! Static `[ZeroCopyGrant; 256]` table enabling `.aep` applications and `.adm` Ring-3
//! drivers to share owner physical memory frames directly across isolated CR3 address
//! spaces without 16 KiB bounce copies.
//!
//! Security & memory-safety invariants:
//! - Strictly `#![no_std]` and zero-heap (fixed `.bss` array guarded by `AtomicBool` lock).
//! - Canonical lower-half Ring-3 VA bounds (`< 0x0000_8000_0000_0000`) & overflow checks.
//! - Monotonic permission attenuation (`req_perms ⊆ grant.perms`), always `FLAG_NO_EXECUTE`.
//! - Every peer leaf PTE/PDE is tagged `FLAG_BORROWED` so peer teardown never double-frees.
//! - Revocation unmaps peer PTEs/PDEs and runs `INVPCID` single-address (`invlpg` fallback).

use crate::mm::paging::{
    is_2m_aligned, AddressSpace, FLAG_BORROWED, FLAG_CACHE_DISABLE, FLAG_HUGE_2M,
    FLAG_NO_EXECUTE, FLAG_PRESENT, FLAG_USER, FLAG_WRITABLE, HUGE_PAGE_2M,
};
use abanto_abi::grant::{
    GRANT_FLAG_2M_HUGE, GRANT_FLAG_NO_CACHE, GRANT_MAX_BYTES_4K, GRANT_MAX_ENTRIES,
    GRANT_MAX_PAGES_4K, GRANT_PEER_ANY_ADM, GRANT_PERM_READ, GRANT_PERM_RW, GRANT_PERM_WRITE,
};
use abanto_abi::sovereign_call::KernelVerdict;
use abanto_abi::PAGE_SIZE_4K;

const USER_CANONICAL_LIMIT: u64 = 0x0000_8000_0000_0000;

#[derive(Copy, Clone)]
pub struct ZeroCopyGrant {
    pub active: bool,
    pub mapped: bool,
    pub is_2m: bool,
    pub _pad: u8,
    pub perms: u32,
    pub flags: u32,
    pub page_count: u32,
    pub grant_id: u64,
    pub owner_domain: u64,
    pub peer_domain: u64,
    pub owner_va: u64,
    pub peer_va: u64,
    pub byte_len: u64,
    pub mapped_len: u64,
    pub peer_space: AddressSpace,
    pub frames: [u64; GRANT_MAX_PAGES_4K],
}

impl ZeroCopyGrant {
    pub const EMPTY: Self = Self {
        active: false,
        mapped: false,
        is_2m: false,
        _pad: 0,
        perms: 0,
        flags: 0,
        page_count: 0,
        grant_id: 0,
        owner_domain: 0,
        peer_domain: 0,
        owner_va: 0,
        peer_va: 0,
        byte_len: 0,
        mapped_len: 0,
        peer_space: AddressSpace::EMPTY,
        frames: [0u64; GRANT_MAX_PAGES_4K],
    };
}

pub struct GrantTable {
    entries: [ZeroCopyGrant; GRANT_MAX_ENTRIES],
    next_id: u64,
    active_count: usize,
}

impl GrantTable {
    pub const fn new() -> Self {
        Self {
            entries: [ZeroCopyGrant::EMPTY; GRANT_MAX_ENTRIES],
            next_id: 1,
            active_count: 0,
        }
    }

    pub fn active_count(&self) -> usize {
        self.active_count
    }

    #[inline]
    fn valid_user_span(va: u64, byte_len: u64) -> bool {
        if va == 0 || byte_len == 0 {
            return false;
        }
        let Some(end) = va.checked_add(byte_len) else {
            return false;
        };
        end <= USER_CANONICAL_LIMIT
    }

    /// Creates a new zero-copy grant covering `[owner_va, owner_va + byte_len)` inside `owner_space`.
    pub fn create(
        &mut self,
        owner_domain: u64,
        owner_space: AddressSpace,
        owner_va: u64,
        byte_len: u64,
        peer_domain: u64,
        perms: u32,
        flags: u32,
    ) -> Result<u64, KernelVerdict> {
        if owner_domain == 0 || owner_space.pml4_phys == 0 {
            return Err(KernelVerdict::CapSealMismatch);
        }
        let eff_perms = perms & GRANT_PERM_RW;
        if eff_perms == 0 {
            return Err(KernelVerdict::CapSealMismatch);
        }
        if !Self::valid_user_span(owner_va, byte_len) {
            return Err(KernelVerdict::ArenaOutOfBounds);
        }

        let want_2m = (flags & GRANT_FLAG_2M_HUGE) != 0;
        let mut slot_idx: Option<usize> = None;
        for i in 0..GRANT_MAX_ENTRIES {
            if !self.entries[i].active {
                slot_idx = Some(i);
                break;
            }
        }
        let Some(idx) = slot_idx else {
            return Err(KernelVerdict::ResourceUnavailable);
        };

        let mut grant = ZeroCopyGrant::EMPTY;
        if want_2m {
            if !is_2m_aligned(owner_va) || !is_2m_aligned(byte_len) {
                return Err(KernelVerdict::ArenaOutOfBounds);
            }
            let count = (byte_len / HUGE_PAGE_2M) as usize;
            if count == 0 || count > GRANT_MAX_PAGES_4K {
                return Err(KernelVerdict::ArenaOutOfBounds);
            }
            for p in 0..count {
                let va = owner_va + (p as u64) * HUGE_PAGE_2M;
                let phys = owner_space
                    .translate(va)
                    .ok_or(KernelVerdict::ArenaOutOfBounds)?;
                if !is_2m_aligned(phys) {
                    return Err(KernelVerdict::ArenaOutOfBounds);
                }
                grant.frames[p] = phys;
            }
            grant.is_2m = true;
            grant.page_count = count as u32;
        } else {
            if (owner_va & (PAGE_SIZE_4K as u64 - 1)) != 0 {
                return Err(KernelVerdict::ArenaOutOfBounds);
            }
            if byte_len > GRANT_MAX_BYTES_4K as u64 {
                return Err(KernelVerdict::ArenaOutOfBounds);
            }
            let count = ((byte_len + PAGE_SIZE_4K as u64 - 1) / PAGE_SIZE_4K as u64) as usize;
            if count == 0 || count > GRANT_MAX_PAGES_4K {
                return Err(KernelVerdict::ArenaOutOfBounds);
            }
            for p in 0..count {
                let va = owner_va + (p as u64) * PAGE_SIZE_4K as u64;
                let phys = owner_space
                    .translate(va)
                    .ok_or(KernelVerdict::ArenaOutOfBounds)?;
                grant.frames[p] = phys;
            }
            grant.is_2m = false;
            grant.page_count = count as u32;
        }

        let gid = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        if self.next_id == 0 {
            self.next_id = 1;
        }

        grant.active = true;
        grant.mapped = false;
        grant.perms = eff_perms;
        grant.flags = flags;
        grant.grant_id = gid;
        grant.owner_domain = owner_domain;
        grant.peer_domain = peer_domain;
        grant.owner_va = owner_va;
        grant.byte_len = byte_len;

        self.entries[idx] = grant;
        self.active_count = self.active_count.saturating_add(1);
        Ok(gid)
    }

    /// Maps an active grant directly into `peer_space` at `peer_va` with `FLAG_BORROWED`
    /// and `FLAG_NO_EXECUTE`. Enforces peer authorization and monotonic permissions.
    pub fn map_into_peer(
        &mut self,
        caller_domain: u64,
        is_adm_sandbox: bool,
        peer_space: AddressSpace,
        grant_id: u64,
        peer_va: u64,
        req_perms: u32,
    ) -> Result<usize, KernelVerdict> {
        if grant_id == 0 || peer_space.pml4_phys == 0 {
            return Err(KernelVerdict::CapSealMismatch);
        }
        let Some(idx) = self.find_index(grant_id) else {
            return Err(KernelVerdict::ResourceUnavailable);
        };
        let grant = &mut self.entries[idx];

        let peer_ok = (grant.peer_domain == GRANT_PEER_ANY_ADM && is_adm_sandbox)
            || (grant.peer_domain != GRANT_PEER_ANY_ADM && grant.peer_domain == caller_domain)
            || grant.owner_domain == caller_domain;
        if !peer_ok {
            return Err(KernelVerdict::CapSealMismatch);
        }

        let eff_perms = if req_perms == 0 {
            grant.perms & GRANT_PERM_READ
        } else {
            req_perms & GRANT_PERM_RW
        };
        if eff_perms == 0 || (eff_perms & !grant.perms) != 0 {
            return Err(KernelVerdict::CapSealMismatch);
        }

        let span = if grant.is_2m {
            (grant.page_count as u64) * HUGE_PAGE_2M
        } else {
            (grant.page_count as u64) * PAGE_SIZE_4K as u64
        };
        if !Self::valid_user_span(peer_va, span) {
            return Err(KernelVerdict::ArenaOutOfBounds);
        }
        if grant.is_2m && !is_2m_aligned(peer_va) {
            return Err(KernelVerdict::ArenaOutOfBounds);
        }
        if !grant.is_2m && (peer_va & (PAGE_SIZE_4K as u64 - 1)) != 0 {
            return Err(KernelVerdict::ArenaOutOfBounds);
        }

        // If previously mapped somewhere else, clean up the old peer mapping first.
        if grant.mapped && grant.peer_space.pml4_phys != 0 {
            Self::unmap_grant_pages(grant);
        }

        let mut pte_flags = FLAG_PRESENT | FLAG_USER | FLAG_BORROWED | FLAG_NO_EXECUTE;
        if (eff_perms & GRANT_PERM_WRITE) != 0 {
            pte_flags |= FLAG_WRITABLE;
        }
        if (grant.flags & GRANT_FLAG_NO_CACHE) != 0 {
            pte_flags |= FLAG_CACHE_DISABLE;
        }

        let count = grant.page_count as usize;
        for p in 0..count {
            let phys = grant.frames[p];
            let res = if grant.is_2m {
                let va = peer_va + (p as u64) * HUGE_PAGE_2M;
                peer_space.map_2m(va, phys, pte_flags | FLAG_HUGE_2M)
            } else {
                let va = peer_va + (p as u64) * PAGE_SIZE_4K as u64;
                peer_space.map_4k(va, phys, pte_flags)
            };
            if res.is_err() {
                // Roll back partial mappings cleanly.
                for r in 0..p {
                    if grant.is_2m {
                        let _ = peer_space.unmap_2m(peer_va + (r as u64) * HUGE_PAGE_2M);
                    } else {
                        let _ = peer_space.unmap_4k(peer_va + (r as u64) * PAGE_SIZE_4K as u64);
                    }
                }
                return Err(KernelVerdict::IommuFaultBlocked);
            }
        }

        grant.mapped = true;
        grant.peer_va = peer_va;
        grant.peer_space = peer_space;
        grant.mapped_len = grant.byte_len;
        Ok(grant.byte_len as usize)
    }

    /// Unmaps any transient peer mapping without revoking the owner's grant slot.
    /// Used when an `.adm` sandbox dispatch completes.
    pub fn unmap_peer_mapping(&mut self, grant_id: u64) {
        if let Some(idx) = self.find_index(grant_id) {
            let grant = &mut self.entries[idx];
            if grant.mapped && grant.peer_space.pml4_phys != 0 {
                Self::unmap_grant_pages(grant);
            }
        }
    }

    /// Verifies that `grant_id` exists, is active, and is owned by `owner_domain`.
    pub fn validate_owner(&self, grant_id: u64, owner_domain: u64) -> bool {
        if let Some(idx) = self.find_index(grant_id) {
            let g = &self.entries[idx];
            return g.active && g.owner_domain == owner_domain;
        }
        false
    }

    /// Returns `(phys_frame0, byte_len, peer_domain)` if `grant_id` is owned by `owner_domain`.
    pub fn get_owner_grant_info(&self, grant_id: u64, owner_domain: u64) -> Option<(u64, u64, u64)> {
        let idx = self.find_index(grant_id)?;
        let g = &self.entries[idx];
        if g.active && g.owner_domain == owner_domain && g.page_count > 0 {
            Some((g.frames[0], g.byte_len, g.peer_domain))
        } else {
            None
        }
    }

    /// Revokes an active grant owned by `caller_domain`, unmapping peer PTEs/PDEs
    /// and issuing targeted `INVPCID` (`invlpg` fallback).
    pub fn revoke(&mut self, caller_domain: u64, grant_id: u64) -> Result<(), KernelVerdict> {
        let Some(idx) = self.find_index(grant_id) else {
            return Err(KernelVerdict::ResourceUnavailable);
        };
        if self.entries[idx].owner_domain != caller_domain {
            return Err(KernelVerdict::CapSealMismatch);
        }
        let grant = &mut self.entries[idx];
        if grant.mapped && grant.peer_space.pml4_phys != 0 {
            Self::unmap_grant_pages(grant);
        }
        *grant = ZeroCopyGrant::EMPTY;
        self.active_count = self.active_count.saturating_sub(1);
        Ok(())
    }

    /// Revokes all grants owned by or mapped into `domain_id` (used on exit/quarantine).
    pub fn revoke_all_for_domain(&mut self, domain_id: u64) -> usize {
        let mut cleared = 0usize;
        for i in 0..GRANT_MAX_ENTRIES {
            let g = &mut self.entries[i];
            if !g.active {
                continue;
            }
            if g.owner_domain == domain_id {
                if g.mapped && g.peer_space.pml4_phys != 0 {
                    Self::unmap_grant_pages(g);
                }
                *g = ZeroCopyGrant::EMPTY;
                self.active_count = self.active_count.saturating_sub(1);
                cleared += 1;
            } else if g.peer_domain == domain_id && g.mapped {
                Self::unmap_grant_pages(g);
            }
        }
        cleared
    }

    fn unmap_grant_pages(grant: &mut ZeroCopyGrant) {
        let count = grant.page_count as usize;
        for p in 0..count {
            if grant.is_2m {
                let va = grant.peer_va + (p as u64) * HUGE_PAGE_2M;
                let _ = grant.peer_space.unmap_2m(va);
            } else {
                let va = grant.peer_va + (p as u64) * PAGE_SIZE_4K as u64;
                let _ = grant.peer_space.unmap_4k(va);
            }
        }
        grant.mapped = false;
        grant.peer_va = 0;
        grant.peer_space = AddressSpace::EMPTY;
        grant.mapped_len = 0;
    }

    #[inline]
    fn find_index(&self, grant_id: u64) -> Option<usize> {
        if grant_id == 0 {
            return None;
        }
        for i in 0..GRANT_MAX_ENTRIES {
            if self.entries[i].active && self.entries[i].grant_id == grant_id {
                return Some(i);
            }
        }
        None
    }
}
