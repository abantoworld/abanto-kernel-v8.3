//! Lock-Free Async Doorbell Registration & Wake Dispatch (`crates/abanto-kernel/src/proc/doorbell.rs`)
//!
//! Static zero-heap `[KernelDoorbell; 64]` registry binding shared SPSC doorbell
//! ring pages (`abanto_abi::doorbell::DoorbellRingHeader`) allocated over Zero-Copy
//! Grants to Ring-3 peer domains (`chrome.aep` <-> `netstack.adm`).
//!
//! Strictly `#![no_std]` and zero-heap.

use abanto_abi::doorbell::{
    DoorbellRingHeader, DOORBELL_CAP, DOORBELL_MAGIC, MAX_KERNEL_DOORBELLS,
};
use abanto_abi::grant::GRANT_PEER_ANY_ADM;
use abanto_abi::sovereign_call::KernelVerdict;
use core::mem::size_of;

#[derive(Copy, Clone)]
pub struct KernelDoorbell {
    pub active: bool,
    pub doorbell_id: u64,
    pub grant_id: u64,
    pub owner_domain: u64,
    pub peer_domain: u64,
    pub ring_phys: u64,
    pub flags: u32,
    pub _pad: u32,
    pub kick_count: u64,
}

impl KernelDoorbell {
    pub const EMPTY: Self = Self {
        active: false,
        doorbell_id: 0,
        grant_id: 0,
        owner_domain: 0,
        peer_domain: 0,
        ring_phys: 0,
        flags: 0,
        _pad: 0,
        kick_count: 0,
    };
}

pub struct DoorbellTable {
    entries: [KernelDoorbell; MAX_KERNEL_DOORBELLS],
    next_id: u64,
    active_count: usize,
}

impl DoorbellTable {
    pub const fn new() -> Self {
        Self {
            entries: [KernelDoorbell::EMPTY; MAX_KERNEL_DOORBELLS],
            next_id: 1,
            active_count: 0,
        }
    }

    pub fn active_count(&self) -> usize {
        self.active_count
    }

    /// Registers or updates an SPSC doorbell channel backed by `grant_id`.
    /// Validates grant ownership, ring capacity/magic, and peer capability authorization.
    pub fn register(
        &mut self,
        owner_domain: u64,
        grant_id: u64,
        peer_domain: u64,
        flags: u32,
    ) -> Result<u64, KernelVerdict> {
        if owner_domain == 0 || grant_id == 0 {
            return Err(KernelVerdict::CapSealMismatch);
        }
        let Some((phys0, byte_len, grant_peer)) =
            crate::proc::grant_owner_info(grant_id, owner_domain)
        else {
            return Err(KernelVerdict::CapSealMismatch);
        };
        if phys0 == 0 || byte_len < size_of::<DoorbellRingHeader>() as u64 {
            return Err(KernelVerdict::ArenaOutOfBounds);
        }
        let eff_peer = if peer_domain != 0 {
            if grant_peer != 0 && grant_peer != GRANT_PEER_ANY_ADM && grant_peer != peer_domain {
                return Err(KernelVerdict::CapSealMismatch);
            }
            peer_domain
        } else {
            grant_peer
        };
        if eff_peer == 0 {
            return Err(KernelVerdict::CapSealMismatch);
        }

        let hhdm = crate::mm::frame::hhdm_offset();
        let hdr = unsafe { &mut *((hhdm + phys0) as *mut DoorbellRingHeader) };
        if hdr.magic != DOORBELL_MAGIC || hdr.capacity != DOORBELL_CAP as u32 {
            return Err(KernelVerdict::ArtifactRejected);
        }

        // Reuse existing registration for `(owner_domain, grant_id)` if already active
        let mut free_idx = None;
        for i in 0..MAX_KERNEL_DOORBELLS {
            let e = &mut self.entries[i];
            if e.active && e.owner_domain == owner_domain && e.grant_id == grant_id {
                e.peer_domain = eff_peer;
                e.flags = flags;
                hdr.doorbell_id = e.doorbell_id;
                hdr.peer_domain = eff_peer as u32;
                return Ok(e.doorbell_id);
            }
            if !e.active && free_idx.is_none() {
                free_idx = Some(i);
            }
        }
        let Some(idx) = free_idx else {
            return Err(KernelVerdict::ResourceUnavailable);
        };

        let db_id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        if self.next_id == 0 {
            self.next_id = 1;
        }

        hdr.doorbell_id = db_id;
        hdr.owner_domain = owner_domain as u32;
        hdr.peer_domain = eff_peer as u32;

        self.entries[idx] = KernelDoorbell {
            active: true,
            doorbell_id: db_id,
            grant_id,
            owner_domain,
            peer_domain: eff_peer,
            ring_phys: phys0,
            flags,
            _pad: 0,
            kick_count: 0,
        };
        self.active_count = self.active_count.saturating_add(1);
        Ok(db_id)
    }

    /// Signals a registered async doorbell channel after SPSC descriptor batch submission.
    /// Increments the shared atomic `irq_seq` and raises `IRQ_BIT_DOORBELL` for domain wakeup.
    pub fn ring(
        &mut self,
        caller_domain: u64,
        is_adm_sandbox: bool,
        doorbell_id: u64,
        batch_count: u64,
    ) -> Result<u64, KernelVerdict> {
        if caller_domain == 0 || doorbell_id == 0 {
            return Err(KernelVerdict::CapSealMismatch);
        }
        for i in 0..MAX_KERNEL_DOORBELLS {
            let e = &mut self.entries[i];
            if e.active && e.doorbell_id == doorbell_id {
                let is_owner = e.owner_domain == caller_domain;
                let is_peer = (e.peer_domain == GRANT_PEER_ANY_ADM && is_adm_sandbox)
                    || (e.peer_domain != GRANT_PEER_ANY_ADM && e.peer_domain == caller_domain);
                if !is_owner && !is_peer {
                    return Err(KernelVerdict::CapSealMismatch);
                }
                e.kick_count = e.kick_count.saturating_add(batch_count.max(1));
                let hhdm = crate::mm::frame::hhdm_offset();
                let hdr = unsafe { &*((hhdm + e.ring_phys) as *const DoorbellRingHeader) };
                if !hdr.is_valid() {
                    return Err(KernelVerdict::IommuFaultBlocked);
                }
                let seq = hdr.bump_irq_seq();
                crate::arch::cpu::signal_irq_wake(crate::arch::cpu::IRQ_BIT_DOORBELL);
                crate::arch::apic::record_hw_irq(crate::arch::apic::IRQ_VEC_DOORBELL);
                return Ok(seq as u64);
            }
        }
        Err(KernelVerdict::ResourceUnavailable)
    }

    /// Revokes all doorbell registrations owned by or targeting `domain_id`.
    pub fn revoke_for_domain(&mut self, domain_id: u64) -> usize {
        if domain_id == 0 {
            return 0;
        }
        let mut removed = 0usize;
        for i in 0..MAX_KERNEL_DOORBELLS {
            let e = &mut self.entries[i];
            if e.active && (e.owner_domain == domain_id || e.peer_domain == domain_id) {
                *e = KernelDoorbell::EMPTY;
                self.active_count = self.active_count.saturating_sub(1);
                removed += 1;
            }
        }
        removed
    }
}
