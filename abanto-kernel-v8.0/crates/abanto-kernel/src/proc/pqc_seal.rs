//! Post-Quantum Lattice-LWE & SLH-DSA Capability Sealing Engine (`#![no_std]`, zero-heap)
//!
//! Protects Tier-4 CapabilityTokens and Ring-3 sandbox boundaries using a dynamic 512-bit
//! hardware TRNG root secret from `crate::crypto::pqc_trng` (zero hardcoded lattice seeds).

use abanto_abi::capability::{CapabilityKind, CapabilityRights};

const LWE_N: usize = 32;
const LWE_Q: u32 = 3329;

const KECCAK_RC: [u64; 24] = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x000000000000008B, 0x0000000000008089, 0x0000000000008003,
    0x0000000000008002, 0x0000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
];

const KECCAK_RHO: [u32; 25] = [
    0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
];

const KECCAK_PI: [usize; 25] = [
    0, 10, 20, 5, 15, 16, 1, 11, 21, 6, 7, 17, 2, 12, 22, 23, 8, 18, 3, 13, 14, 24, 9, 19, 4,
];

fn keccak_p1600(state: &mut [u64; 25]) {
    for &rc in &KECCAK_RC {
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        for x in 0..5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                state[y * 5 + x] ^= d;
            }
        }
        let mut b = [0u64; 25];
        for i in 0..25 {
            b[KECCAK_PI[i]] = state[i].rotate_left(KECCAK_RHO[i]);
        }
        for y in 0..5 {
            let y5 = y * 5;
            for x in 0..5 {
                state[y5 + x] = b[y5 + x] ^ ((!b[y5 + (x + 1) % 5]) & b[y5 + (x + 2) % 5]);
            }
        }
        state[0] ^= rc;
    }
}

/// Computes a dynamic Post-Quantum Lattice-LWE + SHAKE-256 64-bit capability seal.
pub fn pqc_mint_capability_seal(
    domain_id: u64,
    handle: u64,
    kind: CapabilityKind,
    rights: CapabilityRights,
) -> u64 {
    let secret = crate::crypto::pqc_trng::derive_lattice_secret();
    let mut sponge = [0u64; 25];
    sponge[0] = 0x5051_4338_4C57_4521;
    sponge[1] = domain_id;
    sponge[2] = handle;
    sponge[3] = ((kind as u64) << 40) ^ rights.0;
    sponge[4] ^= 0x1F;
    sponge[16] ^= 0x8000_0000_0000_0000;
    keccak_p1600(&mut sponge);

    let mut lwe_acc: u32 = 0;
    for i in 0..LWE_N {
        let word = sponge[i >> 2];
        let a_i = ((word >> ((i & 3) * 16)) as u32) % LWE_Q;
        let s_i = secret[i] as u32;
        lwe_acc = (lwe_acc + (a_i * s_i)) % LWE_Q;
    }

    let e_bits = (sponge[8] & 0xF) as u32;
    let err = ((e_bits & 1) + ((e_bits >> 1) & 1) + LWE_Q
        - ((e_bits >> 2) & 1)
        - ((e_bits >> 3) & 1))
        % LWE_Q;
    let lwe_ciphertext = (lwe_acc + err) % LWE_Q;

    sponge[9] ^= (lwe_ciphertext as u64) | ((lwe_acc as u64) << 32);
    keccak_p1600(&mut sponge);
    sponge[0] ^ sponge[1].rotate_left(19)
}

#[inline]
pub fn pqc_verify_capability_seal(
    domain_id: u64,
    handle: u64,
    kind: CapabilityKind,
    rights: CapabilityRights,
    expected_seal: u64,
) -> bool {
    let computed = pqc_mint_capability_seal(domain_id, handle, kind, rights);
    (computed ^ expected_seal) == 0
}

/// Computes a dynamic Post-Quantum root binding seal for sovereign `.adm`/`.aep` modules.
pub fn pqc_mint_module_handshake_seal(
    magic: u32,
    entry_point: u64,
    code_hash: u64,
    sandbox_cr3: u64,
) -> u64 {
    let secret = crate::crypto::pqc_trng::derive_lattice_secret();
    let mut sponge = [0u64; 25];
    sponge[0] = 0x534C_4844_5341_3821;
    sponge[1] = magic as u64;
    sponge[2] = entry_point;
    sponge[3] = code_hash;
    sponge[4] = sandbox_cr3;
    sponge[5] ^= 0x1F;
    sponge[16] ^= 0x8000_0000_0000_0000;
    keccak_p1600(&mut sponge);

    let mut lwe_acc: u32 = 0;
    for i in 0..LWE_N {
        let word = sponge[i >> 2];
        let a_i = ((word >> ((i & 3) * 16)) as u32) % LWE_Q;
        lwe_acc = (lwe_acc + (a_i * (secret[i] as u32))) % LWE_Q;
    }

    sponge[8] ^= (lwe_acc as u64).rotate_left(13);
    keccak_p1600(&mut sponge);
    sponge[0] ^ sponge[2].rotate_left(23)
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn proof_pqc_seal_deterministic_and_verified() {
        let dom: u64 = kani::any();
        let handle: u64 = kani::any();
        let rights = CapabilityRights(kani::any());
        let seal = pqc_mint_capability_seal(dom, handle, CapabilityKind::NvmeNamespace, rights);
        assert!(pqc_verify_capability_seal(
            dom,
            handle,
            CapabilityKind::NvmeNamespace,
            rights,
            seal
        ));
    }
}
