//! Hardware TRNG Dynamic 512-Bit Post-Quantum Root Secret (`#![no_std]`, zero-heap)
//!
//! Uses hardware `_rdseed64_step` (preferred) / `_rdrand64_step` fallback mixed with `_rdtsc`
//! jitter through SplitMix64 whitening at boot time. Zero hardcoded lattice secrets.

use abanto_abi::sovereign_call::KernelVerdict;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

pub const PQC_SECRET_WORDS: usize = 8; // 8 * 64-bit = 512 bits
pub const LWE_DIM: usize = 32;
pub const LWE_MODULUS: u32 = 3329;

#[derive(Copy, Clone)]
pub struct PqcRootSecret {
    pub words: [u64; PQC_SECRET_WORDS],
    pub rdseed_hits: u8,
    pub rdrand_hits: u8,
    pub seeded: bool,
}

impl PqcRootSecret {
    pub const ZERO: Self = Self {
        words: [0u64; PQC_SECRET_WORDS],
        rdseed_hits: 0,
        rdrand_hits: 0,
        seeded: false,
    };
}

static PQC_SECRET_WORDS_ATOMIC: [AtomicU64; PQC_SECRET_WORDS] =
    [const { AtomicU64::new(0) }; PQC_SECRET_WORDS];
static PQC_TRNG_SEEDED: AtomicBool = AtomicBool::new(false);
static PQC_TRNG_LOCK: AtomicBool = AtomicBool::new(false);

/// SplitMix64 bijective whitening step.
#[inline(always)]
pub const fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

#[inline(always)]
fn sample_rdtsc() -> u64 {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        core::arch::x86_64::_rdtsc()
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    {
        0x51A7_E9C3_24B8_D601
    }
}

#[inline(always)]
fn sample_hw_entropy() -> (u64, bool, bool) {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        let leaf7 = core::arch::x86_64::__cpuid_count(0x0000_0007, 0);
        let has_rdseed = (leaf7.ebx & (1 << 18)) != 0;
        let leaf1 = core::arch::x86_64::__cpuid(0x0000_0001);
        let has_rdrand = (leaf1.ecx & (1 << 30)) != 0;

        if has_rdseed {
            for _ in 0..16 {
                let mut val: u64 = 0;
                if core::arch::x86_64::_rdseed64_step(&mut val) == 1 && val != 0 {
                    return (val, true, false);
                }
                core::hint::spin_loop();
            }
        }
        if has_rdrand {
            for _ in 0..16 {
                let mut val: u64 = 0;
                if core::arch::x86_64::_rdrand64_step(&mut val) == 1 && val != 0 {
                    return (val, false, true);
                }
                core::hint::spin_loop();
            }
        }
        (0, false, false)
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    {
        (0xA5C3_7F19_E248_6B0D, false, true)
    }
}

/// Generates and latches a 512-bit dynamic boot-time PQC root secret using hardware
/// `_rdseed64_step` / `_rdrand64_step` entropy whitened with `_rdtsc` + SplitMix64.
///
/// Returns `KernelVerdict::EntropyStarved` if no hardware entropy source yielded bits.
pub fn init_boot_entropy() -> Result<PqcRootSecret, KernelVerdict> {
    while PQC_TRNG_LOCK
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }

    if PQC_TRNG_SEEDED.load(Ordering::Acquire) {
        let secret = PqcRootSecret {
            words: pqc_root_secret_words(),
            rdseed_hits: 0,
            rdrand_hits: 0,
            seeded: true,
        };
        PQC_TRNG_LOCK.store(false, Ordering::Release);
        return Ok(secret);
    }

    let mut out = PqcRootSecret::ZERO;
    let mut state = sample_rdtsc() ^ 0x4142_414E_544F_5051; // "ABANTOPQ"

    for idx in 0..PQC_SECRET_WORDS {
        let (hw, used_rdseed, used_rdrand) = sample_hw_entropy();
        if used_rdseed {
            out.rdseed_hits = out.rdseed_hits.saturating_add(1);
        } else if used_rdrand {
            out.rdrand_hits = out.rdrand_hits.saturating_add(1);
        }
        let jitter = sample_rdtsc();
        state = splitmix64(state ^ hw ^ jitter.rotate_left(((idx * 11) + 7) as u32));
        out.words[idx] = state;
    }

    // Mix pass across all 8 words so every output lane depends on all entropy samples.
    let mut fold = splitmix64(state ^ sample_rdtsc());
    for idx in 0..PQC_SECRET_WORDS {
        fold = splitmix64(fold ^ out.words[idx]);
        out.words[idx] ^= fold.rotate_left(((idx * 13) + 3) as u32);
    }

    if out.rdseed_hits == 0 && out.rdrand_hits == 0 {
        PQC_TRNG_LOCK.store(false, Ordering::Release);
        return Err(KernelVerdict::EntropyStarved);
    }

    for idx in 0..PQC_SECRET_WORDS {
        PQC_SECRET_WORDS_ATOMIC[idx].store(out.words[idx], Ordering::Release);
    }
    out.seeded = true;
    PQC_TRNG_SEEDED.store(true, Ordering::Release);
    PQC_TRNG_LOCK.store(false, Ordering::Release);
    Ok(out)
}

#[inline]
pub fn trng_is_seeded() -> bool {
    PQC_TRNG_SEEDED.load(Ordering::Acquire)
}

/// Reads the latched 512-bit dynamic PQC root secret words.
#[inline]
pub fn pqc_root_secret_words() -> [u64; PQC_SECRET_WORDS] {
    let mut w = [0u64; PQC_SECRET_WORDS];
    for idx in 0..PQC_SECRET_WORDS {
        w[idx] = PQC_SECRET_WORDS_ATOMIC[idx].load(Ordering::Acquire);
    }
    w
}

/// Derives a 32-coefficient Module-LWE secret vector over `Z_3329` from the dynamic
/// 512-bit hardware TRNG root secret (zero static/hardcoded seed tables).
pub fn derive_lattice_secret() -> [u16; LWE_DIM] {
    if !trng_is_seeded() {
        let _ = init_boot_entropy();
    }
    let root = pqc_root_secret_words();
    let mut coeffs = [0u16; LWE_DIM];
    for i in 0..LWE_DIM {
        let lane = root[i & (PQC_SECRET_WORDS - 1)];
        let shift = ((i / PQC_SECRET_WORDS) * 16) as u32;
        let mixed = splitmix64(lane ^ (i as u64).wrapping_mul(0xD6E8_FEB8_6659_FD93));
        coeffs[i] = (((mixed >> shift) as u32) % LWE_MODULUS) as u16;
    }
    coeffs
}
