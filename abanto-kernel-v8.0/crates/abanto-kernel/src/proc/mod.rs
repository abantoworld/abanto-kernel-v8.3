pub mod epoch;
pub mod hw_enclave;
pub mod ai_shield;
pub mod pqc_seal;
pub mod abanto_bin;
pub mod adm_mgr;
pub mod domain;
pub mod doorbell;
pub mod gdi_mgr;
pub mod grant;
pub mod scheduler;

use ai_shield::{AiBehavioralShield, BehavioralVerdict, DomainBehaviorProfile};
use hw_enclave::{HardwareEnclaveContext, HardwareSecurityEnclaveManager, TeeHardwareCaps};
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, Ordering};

pub struct AiShieldCell {
    lock: AtomicBool,
    inner: UnsafeCell<AiBehavioralShield>,
}

// SAFETY: Access to `AiBehavioralShield` is serialized via `AtomicBool` spinlock.
unsafe impl Sync for AiShieldCell {}

impl AiShieldCell {
    pub const fn new() -> Self {
        Self {
            lock: AtomicBool::new(false),
            inner: UnsafeCell::new(AiBehavioralShield::new()),
        }
    }

    #[inline]
    pub fn with_lock<R>(&self, f: impl FnOnce(&mut AiBehavioralShield) -> R) -> R {
        while self
            .lock
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            crate::arch::apic::process_local_tlb_shootdown();
            core::hint::spin_loop();
        }
        let res = unsafe { f(&mut *self.inner.get()) };
        self.lock.store(false, Ordering::Release);
        res
    }
}

pub static AI_SHIELD: AiShieldCell = AiShieldCell::new();

#[inline]
pub fn shield_register_domain(domain_id: u64) {
    AI_SHIELD.with_lock(|s| s.register_domain(domain_id));
}

#[inline]
pub fn shield_record_syscall(domain_id: u64) {
    AI_SHIELD.with_lock(|s| s.record_syscall(domain_id));
}

#[inline]
pub fn shield_record_capability_violation(domain_id: u64) {
    AI_SHIELD.with_lock(|s| s.record_capability_violation(domain_id));
}

#[inline]
pub fn shield_record_page_fault(domain_id: u64) {
    AI_SHIELD.with_lock(|s| s.record_page_fault(domain_id));
}

#[inline]
pub fn shield_record_ring_drop(domain_id: u64) {
    AI_SHIELD.with_lock(|s| s.record_ring_drop(domain_id));
}

#[inline]
pub fn shield_evaluate_and_adapt(
    domain_id: u64,
    is_interactive_ui: bool,
) -> (BehavioralVerdict, u32) {
    AI_SHIELD.with_lock(|s| s.evaluate_and_adapt(domain_id, is_interactive_ui))
}

#[inline]
pub fn shield_domain_snapshot(domain_id: u64) -> Option<DomainBehaviorProfile> {
    AI_SHIELD.with_lock(|s| s.get_domain_snapshot(domain_id))
}

pub struct HwEnclaveCell {
    lock: AtomicBool,
    inner: UnsafeCell<HardwareSecurityEnclaveManager>,
}

// SAFETY: Access to `HardwareSecurityEnclaveManager` is serialized via `AtomicBool` spinlock.
unsafe impl Sync for HwEnclaveCell {}

impl HwEnclaveCell {
    pub const fn new() -> Self {
        Self {
            lock: AtomicBool::new(false),
            inner: UnsafeCell::new(HardwareSecurityEnclaveManager::new()),
        }
    }

    #[inline]
    pub fn with_lock<R>(&self, f: impl FnOnce(&mut HardwareSecurityEnclaveManager) -> R) -> R {
        while self
            .lock
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            crate::arch::apic::process_local_tlb_shootdown();
            core::hint::spin_loop();
        }
        let res = unsafe { f(&mut *self.inner.get()) };
        self.lock.store(false, Ordering::Release);
        res
    }
}

pub static HW_ENCLAVE: HwEnclaveCell = HwEnclaveCell::new();

pub fn enclave_init_hardware() -> TeeHardwareCaps {
    HW_ENCLAVE.with_lock(|m| {
        m.init_hardware();
        m.hw_caps
    })
}

#[inline]
pub fn enclave_provision_domain(
    domain_id: u64,
    stack_base: u64,
    stack_bytes: u32,
    ring_base: u64,
    ring_bytes: u32,
) -> HardwareEnclaveContext {
    HW_ENCLAVE.with_lock(|m| {
        m.provision_domain_enclave(domain_id, stack_base, stack_bytes, ring_base, ring_bytes)
    })
}

#[inline]
pub fn enclave_protect_phys_page(phys_addr: u64) -> u64 {
    HW_ENCLAVE.with_lock(|m| m.protect_phys_page(phys_addr))
}

#[inline]
pub fn enclave_sev_mask() -> u64 {
    HW_ENCLAVE.with_lock(|m| m.hw_caps.sev_encryption_mask())
}

#[inline]
pub fn enclave_get_domain(domain_id: u64) -> Option<HardwareEnclaveContext> {
    HW_ENCLAVE.with_lock(|m| m.get_enclave(domain_id))
}

pub struct GrantTableCell {
    lock: AtomicBool,
    inner: UnsafeCell<grant::GrantTable>,
}

// SAFETY: Access to `GrantTable` is serialized via `AtomicBool` spinlock.
unsafe impl Sync for GrantTableCell {}

impl GrantTableCell {
    pub const fn new() -> Self {
        Self {
            lock: AtomicBool::new(false),
            inner: UnsafeCell::new(grant::GrantTable::new()),
        }
    }

    #[inline]
    pub fn with_lock<R>(&self, f: impl FnOnce(&mut grant::GrantTable) -> R) -> R {
        while self
            .lock
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            crate::arch::apic::process_local_tlb_shootdown();
            core::hint::spin_loop();
        }
        let res = unsafe { f(&mut *self.inner.get()) };
        self.lock.store(false, Ordering::Release);
        res
    }
}

pub static GRANT_TABLE: GrantTableCell = GrantTableCell::new();

#[inline]
pub fn grant_create(
    owner_domain: u64,
    owner_space: crate::mm::paging::AddressSpace,
    owner_va: u64,
    byte_len: u64,
    peer_domain: u64,
    perms: u32,
    flags: u32,
) -> Result<u64, abanto_abi::sovereign_call::KernelVerdict> {
    GRANT_TABLE.with_lock(|t| {
        t.create(owner_domain, owner_space, owner_va, byte_len, peer_domain, perms, flags)
    })
}

#[inline]
pub fn grant_map(
    caller_domain: u64,
    is_adm_sandbox: bool,
    peer_space: crate::mm::paging::AddressSpace,
    grant_id: u64,
    peer_va: u64,
    req_perms: u32,
) -> Result<usize, abanto_abi::sovereign_call::KernelVerdict> {
    GRANT_TABLE.with_lock(|t| {
        t.map_into_peer(caller_domain, is_adm_sandbox, peer_space, grant_id, peer_va, req_perms)
    })
}

#[inline]
pub fn grant_revoke(caller_domain: u64, grant_id: u64) -> Result<(), abanto_abi::sovereign_call::KernelVerdict> {
    GRANT_TABLE.with_lock(|t| t.revoke(caller_domain, grant_id))
}

#[inline]
pub fn grant_unmap_peer(grant_id: u64) {
    GRANT_TABLE.with_lock(|t| t.unmap_peer_mapping(grant_id));
}

#[inline]
pub fn grant_validate_owner(grant_id: u64, owner_domain: u64) -> bool {
    GRANT_TABLE.with_lock(|t| t.validate_owner(grant_id, owner_domain))
}

#[inline]
pub fn grant_owner_info(grant_id: u64, owner_domain: u64) -> Option<(u64, u64, u64)> {
    GRANT_TABLE.with_lock(|t| t.get_owner_grant_info(grant_id, owner_domain))
}

#[inline]
pub fn grant_revoke_all_for_domain(domain_id: u64) -> usize {
    GRANT_TABLE.with_lock(|t| t.revoke_all_for_domain(domain_id))
}

pub struct DoorbellTableCell {
    lock: AtomicBool,
    inner: UnsafeCell<doorbell::DoorbellTable>,
}

// SAFETY: Access to `DoorbellTable` is serialized via `AtomicBool` spinlock.
unsafe impl Sync for DoorbellTableCell {}

impl DoorbellTableCell {
    pub const fn new() -> Self {
        Self {
            lock: AtomicBool::new(false),
            inner: UnsafeCell::new(doorbell::DoorbellTable::new()),
        }
    }

    #[inline]
    pub fn with_lock<R>(&self, f: impl FnOnce(&mut doorbell::DoorbellTable) -> R) -> R {
        while self
            .lock
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            crate::arch::apic::process_local_tlb_shootdown();
            core::hint::spin_loop();
        }
        let res = unsafe { f(&mut *self.inner.get()) };
        self.lock.store(false, Ordering::Release);
        res
    }
}

pub static DOORBELL_TABLE: DoorbellTableCell = DoorbellTableCell::new();

#[inline]
pub fn doorbell_register(
    owner_domain: u64,
    grant_id: u64,
    peer_domain: u64,
    flags: u32,
) -> Result<u64, abanto_abi::sovereign_call::KernelVerdict> {
    DOORBELL_TABLE.with_lock(|d| d.register(owner_domain, grant_id, peer_domain, flags))
}

#[inline]
pub fn doorbell_ring(
    caller_domain: u64,
    is_adm_sandbox: bool,
    doorbell_id: u64,
    batch_count: u64,
) -> Result<u64, abanto_abi::sovereign_call::KernelVerdict> {
    DOORBELL_TABLE.with_lock(|d| d.ring(caller_domain, is_adm_sandbox, doorbell_id, batch_count))
}

#[inline]
pub fn doorbell_revoke_for_domain(domain_id: u64) -> usize {
    DOORBELL_TABLE.with_lock(|d| d.revoke_for_domain(domain_id))
}

