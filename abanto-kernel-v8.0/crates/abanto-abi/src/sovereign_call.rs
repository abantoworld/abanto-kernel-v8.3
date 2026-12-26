//! ABANTO-KERNEL v8.1 Sovereign Trap ABI (`abanto-abi::sovereign_call`)
//!
//! 100% independent `#![no_std]`, zero-heap Ring-3 <-> Ring-0 contract.
//! Zero foreign OS conventions, numbering, or stream descriptors.

/// Sovereign hyper/nucleus vector numbers in `0xAB00..=0xAB3F`.
#[repr(u64)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum SovereignCall {
    /// Relinquish current core time quantum to the sovereign scheduler.
    AbDomainYield = 0xAB00,
    /// Seal and terminate the calling domain, reclaiming its conduits and grants.
    AbDomainSealExit = 0xAB01,

    /// Allocate a bidirectional zero-copy conduit endpoint between two domains.
    AbConduitOpen = 0xAB10,
    /// Bind an existing conduit handle to a peer domain or hardware vector.
    AbConduitBind = 0xAB11,
    /// Emit one or more pulse descriptors onto a bound conduit.
    AbPulseEmit = 0xAB12,
    /// Harvest pending pulse descriptors from a bound conduit.
    AbPulseHarvest = 0xAB13,
    /// Suspend current domain until a pulse arrives or deadline expires.
    AbPulseAwait = 0xAB14,
    /// Seal and close a conduit handle irreversibly.
    AbConduitSeal = 0xAB15,

    /// Mint a capability-bounded physical memory arena for the caller or peer.
    AbArenaMint = 0xAB20,
    /// Revoke a previously minted arena and trigger cross-core TLB shootdown.
    AbArenaRevoke = 0xAB21,
    /// Forge a zero-copy page-frame grant shared with an authorized peer domain.
    AbGrantForge = 0xAB22,
    /// Reclaim a forged grant, unmapping peer entries and flushing TLB/INVPCID.
    AbGrantReclaim = 0xAB23,
    /// Dispatch a framed request across the sovereign AIMA zero-copy fabric.
    AbFabricDispatch = 0xAB24,

    /// Query the immutable Ring-0 hardware inventory snapshot.
    AbInventoryQuery = 0xAB30,
    /// Claim exclusive Ring-3 capability ownership of an enumerated PCIe function.
    AbDeviceClaim = 0xAB31,
    /// Bind a hardware interrupt vector (MSI-X / MSI / IOAPIC) to a conduit doorbell.
    AbIrqBindConduit = 0xAB32,
    /// Arm the per-core TSC-Deadline ChronoPulse timer.
    AbChronoArm = 0xAB33,
}

impl SovereignCall {
    #[inline]
    pub const fn from_u64(raw: u64) -> Option<Self> {
        match raw {
            0xAB00 => Some(Self::AbDomainYield),
            0xAB01 => Some(Self::AbDomainSealExit),
            0xAB10 => Some(Self::AbConduitOpen),
            0xAB11 => Some(Self::AbConduitBind),
            0xAB12 => Some(Self::AbPulseEmit),
            0xAB13 => Some(Self::AbPulseHarvest),
            0xAB14 => Some(Self::AbPulseAwait),
            0xAB15 => Some(Self::AbConduitSeal),
            0xAB20 => Some(Self::AbArenaMint),
            0xAB21 => Some(Self::AbArenaRevoke),
            0xAB22 => Some(Self::AbGrantForge),
            0xAB23 => Some(Self::AbGrantReclaim),
            0xAB24 => Some(Self::AbFabricDispatch),
            0xAB30 => Some(Self::AbInventoryQuery),
            0xAB31 => Some(Self::AbDeviceClaim),
            0xAB32 => Some(Self::AbIrqBindConduit),
            0xAB33 => Some(Self::AbChronoArm),
            _ => None,
        }
    }

    #[inline]
    pub const fn is_sovereign_range(raw: u64) -> bool {
        raw >= 0xAB00 && raw <= 0xAB3F
    }
}

pub const AB_CALL_DOMAIN_YIELD: u64 = SovereignCall::AbDomainYield as u64;
pub const AB_CALL_DOMAIN_SEAL_EXIT: u64 = SovereignCall::AbDomainSealExit as u64;
pub const AB_CALL_CONDUIT_OPEN: u64 = SovereignCall::AbConduitOpen as u64;
pub const AB_CALL_CONDUIT_BIND: u64 = SovereignCall::AbConduitBind as u64;
pub const AB_CALL_PULSE_EMIT: u64 = SovereignCall::AbPulseEmit as u64;
pub const AB_CALL_PULSE_HARVEST: u64 = SovereignCall::AbPulseHarvest as u64;
pub const AB_CALL_PULSE_AWAIT: u64 = SovereignCall::AbPulseAwait as u64;
pub const AB_CALL_CONDUIT_SEAL: u64 = SovereignCall::AbConduitSeal as u64;
pub const AB_CALL_ARENA_MINT: u64 = SovereignCall::AbArenaMint as u64;
pub const AB_CALL_ARENA_REVOKE: u64 = SovereignCall::AbArenaRevoke as u64;
pub const AB_CALL_GRANT_FORGE: u64 = SovereignCall::AbGrantForge as u64;
pub const AB_CALL_GRANT_RECLAIM: u64 = SovereignCall::AbGrantReclaim as u64;
pub const AB_CALL_FABRIC_DISPATCH: u64 = SovereignCall::AbFabricDispatch as u64;
pub const AB_CALL_INVENTORY_QUERY: u64 = SovereignCall::AbInventoryQuery as u64;
pub const AB_CALL_DEVICE_CLAIM: u64 = SovereignCall::AbDeviceClaim as u64;
pub const AB_CALL_IRQ_BIND_CONDUIT: u64 = SovereignCall::AbIrqBindConduit as u64;
pub const AB_CALL_CHRONO_ARM: u64 = SovereignCall::AbChronoArm as u64;

/// Strongly-typed sovereign kernel return verdict.
#[repr(i64)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum KernelVerdict {
    AkbOk = 0,
    CapSealMismatch = -1001,
    ConduitExhausted = -1002,
    PulseTimeout = -1003,
    ArenaOutOfBounds = -1004,
    DomainQuarantined = -1005,
    IommuFaultBlocked = -1006,
    EntropyStarved = -1007,
    InvalidVector = -1008,
    ResourceUnavailable = -1009,
    ArtifactRejected = -1010,
}

impl KernelVerdict {
    #[inline]
    pub const fn code(self) -> i64 {
        self as i64
    }

    #[inline]
    pub const fn is_ok(self) -> bool {
        matches!(self, Self::AkbOk)
    }

    #[inline]
    pub const fn from_i64(val: i64) -> Self {
        match val {
            0 => Self::AkbOk,
            -1001 => Self::CapSealMismatch,
            -1002 => Self::ConduitExhausted,
            -1003 => Self::PulseTimeout,
            -1004 => Self::ArenaOutOfBounds,
            -1005 => Self::DomainQuarantined,
            -1006 => Self::IommuFaultBlocked,
            -1007 => Self::EntropyStarved,
            -1008 => Self::InvalidVector,
            -1009 => Self::ResourceUnavailable,
            -1010 => Self::ArtifactRejected,
            _ => Self::InvalidVector,
        }
    }
}

/// Raw x86_64 sovereign trap invocation (3 arguments).
///
/// # Safety
/// Caller must ensure pointer arguments reference valid caller-domain virtual spans.
#[cfg(all(target_arch = "x86_64", not(kani)))]
#[inline(always)]
pub unsafe fn invoke_sovereign3(call: SovereignCall, a0: u64, a1: u64, a2: u64) -> i64 {
    let verdict: i64;
    unsafe {
        core::arch::asm!(
            "syscall",
            inlateout("rax") call as u64 => verdict,
            in("rdi") a0,
            in("rsi") a1,
            in("rdx") a2,
            out("rcx") _,
            out("r11") _,
            options(nostack, preserves_flags)
        );
    }
    verdict
}

/// Raw x86_64 sovereign trap invocation (4 arguments).
///
/// # Safety
/// Caller must ensure pointer arguments reference valid caller-domain virtual spans.
#[cfg(all(target_arch = "x86_64", not(kani)))]
#[inline(always)]
pub unsafe fn invoke_sovereign4(call: SovereignCall, a0: u64, a1: u64, a2: u64, a3: u64) -> i64 {
    let verdict: i64;
    unsafe {
        core::arch::asm!(
            "syscall",
            inlateout("rax") call as u64 => verdict,
            in("rdi") a0,
            in("rsi") a1,
            in("rdx") a2,
            in("r10") a3,
            out("rcx") _,
            out("r11") _,
            options(nostack, preserves_flags)
        );
    }
    verdict
}

#[inline(always)]
pub fn ab_domain_yield() -> KernelVerdict {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        KernelVerdict::from_i64(invoke_sovereign3(SovereignCall::AbDomainYield, 0, 0, 0))
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    KernelVerdict::AkbOk
}

#[inline(always)]
pub fn ab_domain_seal_exit(reason_code: u64) -> ! {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        let _ = invoke_sovereign3(SovereignCall::AbDomainSealExit, reason_code, 0, 0);
        loop {
            core::arch::asm!("pause", options(nomem, nostack));
        }
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    {
        let _ = reason_code;
        loop {
            core::hint::spin_loop();
        }
    }
}

#[inline(always)]
pub fn ab_conduit_open(peer_domain: u64, slot_bytes: u64, flags: u64) -> i64 {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        invoke_sovereign3(SovereignCall::AbConduitOpen, peer_domain, slot_bytes, flags)
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    {
        let _ = (peer_domain, slot_bytes, flags);
        0
    }
}

#[inline(always)]
pub fn ab_conduit_bind(conduit_id: u64, grant_id: u64, peer_domain: u64) -> i64 {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        invoke_sovereign3(SovereignCall::AbConduitBind, conduit_id, grant_id, peer_domain)
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    {
        let _ = (conduit_id, grant_id, peer_domain);
        0
    }
}

#[inline(always)]
pub fn ab_pulse_emit(conduit_id: u64, batch_count: u64, flags: u64) -> i64 {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        invoke_sovereign3(SovereignCall::AbPulseEmit, conduit_id, batch_count, flags)
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    {
        let _ = (conduit_id, batch_count, flags);
        0
    }
}

#[inline(always)]
pub fn ab_pulse_harvest(conduit_id: u64, dst_va: u64, max_bytes: u64) -> i64 {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        invoke_sovereign3(SovereignCall::AbPulseHarvest, conduit_id, dst_va, max_bytes)
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    {
        let _ = (conduit_id, dst_va, max_bytes);
        0
    }
}

#[inline(always)]
pub fn ab_pulse_await(conduit_id: u64, timeout_cycles: u64) -> i64 {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        invoke_sovereign3(SovereignCall::AbPulseAwait, conduit_id, timeout_cycles, 0)
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    {
        let _ = (conduit_id, timeout_cycles);
        0
    }
}

#[inline(always)]
pub fn ab_conduit_seal(conduit_id: u64) -> KernelVerdict {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        KernelVerdict::from_i64(invoke_sovereign3(SovereignCall::AbConduitSeal, conduit_id, 0, 0))
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    {
        let _ = conduit_id;
        KernelVerdict::AkbOk
    }
}

#[inline(always)]
pub fn ab_arena_mint(req_bytes: u64, alignment: u64, numa_hint: u64) -> i64 {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        invoke_sovereign3(SovereignCall::AbArenaMint, req_bytes, alignment, numa_hint)
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    {
        let _ = (req_bytes, alignment, numa_hint);
        0
    }
}

#[inline(always)]
pub fn ab_arena_revoke(arena_id: u64) -> KernelVerdict {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        KernelVerdict::from_i64(invoke_sovereign3(SovereignCall::AbArenaRevoke, arena_id, 0, 0))
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    {
        let _ = arena_id;
        KernelVerdict::AkbOk
    }
}

#[inline(always)]
pub fn ab_grant_forge(req: &mut crate::grant::GrantCreateRequest) -> i64 {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        invoke_sovereign3(
            SovereignCall::AbGrantForge,
            req as *mut _ as u64,
            core::mem::size_of::<crate::grant::GrantCreateRequest>() as u64,
            0,
        )
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    {
        let _ = req;
        0
    }
}

#[inline(always)]
pub fn ab_grant_reclaim(grant_id: u64) -> KernelVerdict {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        KernelVerdict::from_i64(invoke_sovereign3(SovereignCall::AbGrantReclaim, grant_id, 0, 0))
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    {
        let _ = grant_id;
        KernelVerdict::AkbOk
    }
}

#[inline(always)]
pub fn ab_fabric_dispatch(op_code: u64, frame_va: u64, frame_len: u64, flags: u64) -> i64 {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        invoke_sovereign4(SovereignCall::AbFabricDispatch, op_code, frame_va, frame_len, flags)
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    {
        let _ = (op_code, frame_va, frame_len, flags);
        0
    }
}

#[inline(always)]
pub fn ab_inventory_query(dst_va: u64, dst_cap: u64) -> i64 {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        invoke_sovereign3(SovereignCall::AbInventoryQuery, dst_va, dst_cap, 0)
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    {
        let _ = (dst_va, dst_cap);
        0
    }
}

#[inline(always)]
pub fn ab_device_claim(bdf_packed: u64, cap_seal: u64) -> i64 {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        invoke_sovereign3(SovereignCall::AbDeviceClaim, bdf_packed, cap_seal, 0)
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    {
        let _ = (bdf_packed, cap_seal);
        0
    }
}

#[inline(always)]
pub fn ab_irq_bind_conduit(irq_vector: u64, conduit_id: u64, target_core: u64) -> i64 {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        invoke_sovereign3(
            SovereignCall::AbIrqBindConduit,
            irq_vector,
            conduit_id,
            target_core,
        )
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    {
        let _ = (irq_vector, conduit_id, target_core);
        0
    }
}

#[inline(always)]
pub fn ab_chrono_arm(delta_cycles: u64, mode_flags: u64) -> KernelVerdict {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        KernelVerdict::from_i64(invoke_sovereign3(
            SovereignCall::AbChronoArm,
            delta_cycles,
            mode_flags,
            0,
        ))
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    {
        let _ = (delta_cycles, mode_flags);
        KernelVerdict::AkbOk
    }
}
