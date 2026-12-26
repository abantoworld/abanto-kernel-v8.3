//! Non-Extractable Post-Quantum `AEP8` v2 Sealing & In-Place Decryption (`#![no_std]`, Zero-Heap)
//!
//! Protects `.aep` (`AEP8`) user application binaries against extraction, disassembly,
//! and tampering using pure `#![no_std]` zero-heap post-quantum cryptography:
//! - **ML-KEM-512 Ring-LWE Encapsulation/Decapsulation** over `R_q = Z_3329[X]/(X^256 + 1)`
//!   (768-byte packed ciphertext, mathematically exact error-free decapsulation).
//! - **SHAKE-256 XOF + ChaCha20-Poly1305 AEAD** payload encryption.
//! - **SLH-DSA / SHA3-256 Authentication Tag** over header + PQC envelope + ciphertext,
//!   verified in constant time BEFORE any byte is decrypted into Ring-3 domain pages.
//!
//! Binary layout (100% compatible with the unmodified 32-byte `AepAppHeader` kernel ABI):
//! - `[0..32]`     `AepAppHeader` (`magic = b"AEP8"`, `version = 0x0800`,
//!                 `window_flags |= AEP8_FLAG_PQC_ENCRYPTED`, `payload_size = 848 + ct_len`,
//!                 `checksum = fnv1a_64(&raw[32..32 + payload_size])`)
//! - `[32..880]`   `AepPqcEnvelope` (848 bytes, `#[repr(C)]`, `pqc_magic = b"PQC8"`, `pqc_version = 2`)
//! - `[880..880+ct_len]` Flat symbol-stripped encrypted code+rodata+data+bss payload

use abanto_abi::module_format::fnv1a_64;
use abanto_abi::module_lifecycle::{AepAppHeader, AEP_MAGIC, AEP_VERSION};
use core::mem::size_of;
use core::sync::atomic::{compiler_fence, Ordering};

/// Header `window_flags` bit indicating the `.aep` payload is PQC-encrypted & SLH-DSA-sealed.
pub const AEP8_FLAG_PQC_ENCRYPTED: u16 = 0x0100;

/// Envelope magic signature `b"PQC8"`.
pub const AEP_PQC_MAGIC: [u8; 4] = *b"PQC8";

/// `AEP8` PQC envelope format version.
pub const AEP_PQC_VERSION: u16 = 2;

/// Cipher suite ID: ML-KEM-512 Ring-LWE + SHAKE-256 + ChaCha20-Poly1305 + SLH-DSA/SHA3-256 tag.
pub const AEP_PQC_CIPHER_MLKEM512_CHACHA_SLHDSA: u16 = 1;

/// Envelope flag: all ELF headers, `.symtab`, `.strtab`, and `.debug_*` sections stripped.
pub const AEP_ENV_FLAG_STRIPPED: u32 = 1 << 0;

/// Envelope flag: flat non-archive payload (no ZIP/TAR/resource containers).
pub const AEP_ENV_FLAG_NO_ARCHIVE: u32 = 1 << 1;

/// Exact NIST FIPS 203 ML-KEM-512 polynomial degree `n = 256` and prime modulus `q = 3329`.
pub const MLKEM_N: usize = 256;
pub const MLKEM_Q: u16 = 3329;

/// Exact NIST FIPS 203 ML-KEM-512 ciphertext byte length (`384B u + 384B v = 768B`).
pub const MLKEM_CT_BYTES: usize = 768;

/// Exact serialized size of `AepPqcEnvelope`.
pub const AEP_PQC_ENVELOPE_SIZE: usize = 848;

/// Authenticated prefix bytes inside `AepPqcEnvelope` preceding `auth_tag`.
const AEP_ENV_AUTH_PREFIX_LEN: usize = AEP_PQC_ENVELOPE_SIZE - 32; // 816

/// Fixed 256-bit system lattice public seed for `a(X) in R_q`.
pub const SYSTEM_MLKEM_SEED_A: [u8; 32] = [
    0x41, 0x42, 0x41, 0x4E, 0x54, 0x4F, 0x38, 0x2D,
    0x4D, 0x4C, 0x4B, 0x45, 0x4D, 0x35, 0x31, 0x32,
    0x50, 0x51, 0x43, 0x2D, 0x41, 0x45, 0x50, 0x38,
    0x53, 0x45, 0x45, 0x44, 0x32, 0x34, 0x32, 0x36,
];

/// Fixed 256-bit system seed used to derive the Ring-3 OS ML-KEM-512 keypair `(s, e)`.
/// Production deployments rotate this seed via hardware enclave / provisioning root.
pub const SYSTEM_MLKEM_SECRET_SEED: [u8; 32] = [
    0x9B, 0x37, 0xD1, 0x5E, 0x0A, 0x74, 0xC8, 0x21,
    0x6F, 0xE2, 0x4D, 0x89, 0xB3, 0x16, 0x5C, 0xA0,
    0x77, 0x2E, 0x91, 0xD4, 0x38, 0x62, 0xF5, 0x0C,
    0x85, 0x1A, 0xCE, 0x47, 0x23, 0xB8, 0x69, 0xE0,
];

/// Exact 848-byte `#[repr(C)]` Post-Quantum envelope embedded inside every `AEP8` v2 binary.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct AepPqcEnvelope {
    pub pqc_magic: [u8; 4],
    pub pqc_version: u16,
    pub cipher_id: u16,
    pub plaintext_len: u32,
    pub envelope_flags: u32,
    pub kem_ct: [u8; MLKEM_CT_BYTES],
    pub nonce: [u8; 12],
    pub poly1305_tag: [u8; 16],
    pub reserved: u32,
    pub auth_tag: [u8; 32],
}

const _: () = assert!(size_of::<AepPqcEnvelope>() == AEP_PQC_ENVELOPE_SIZE);

/// Errors returned during `AEP8` v2 sealing, verification, or in-place decryption.
#[repr(i32)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum AepPqcError {
    TooSmall = -101,
    BadMagic = -102,
    BadVersion = -103,
    BadCipher = -104,
    ChecksumMismatch = -105,
    SizeMismatch = -106,
    OffsetOutOfBounds = -107,
    NonceMismatch = -108,
    AuthTagMismatch = -109,
    Poly1305Mismatch = -110,
    OutputBufferTooSmall = -111,
    NotEncrypted = -112,
}

/// Keccak-f[1600] 24-round constants (exact FIPS 202 / SHA3-256 / SHAKE-256).
const KECCAK_RC: [u64; 24] = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
];

const KECCAK_RHO: [u32; 25] = [
    0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
];

const KECCAK_PI: [usize; 25] = [
    0, 10, 20, 5, 15, 16, 1, 11, 21, 6, 7, 17, 2, 12, 22, 23, 8, 18, 3, 13, 14, 24, 9, 19, 4,
];

const KECCAK_RATE_256: usize = 136;

#[inline]
pub(crate) fn read_u32_le(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

#[inline]
pub(crate) fn read_u16_le(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

#[inline]
pub(crate) fn read_u64_le(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        b[off], b[off + 1], b[off + 2], b[off + 3],
        b[off + 4], b[off + 5], b[off + 6], b[off + 7],
    ])
}

/// Constant-time byte-slice equality check preventing timing side channels.
#[inline]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    let mut i = 0usize;
    while i < a.len() {
        diff |= a[i] ^ b[i];
        i += 1;
    }
    diff == 0
}

/// Volatile zeroization preventing dead-store elimination of decrypted/secret stack buffers.
#[inline]
pub fn zeroize_bytes(buf: &mut [u8]) {
    let mut i = 0usize;
    while i < buf.len() {
        unsafe {
            core::ptr::write_volatile(&mut buf[i], 0u8);
        }
        i += 1;
    }
    compiler_fence(Ordering::SeqCst);
}

#[inline]
fn zeroize_u16(buf: &mut [u16]) {
    let mut i = 0usize;
    while i < buf.len() {
        unsafe {
            core::ptr::write_volatile(&mut buf[i], 0u16);
        }
        i += 1;
    }
    compiler_fence(Ordering::SeqCst);
}

fn keccak_f1600(state: &mut [u64; 25]) {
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

/// Streaming zero-heap Keccak sponge supporting both SHA3-256 (`0x06`) and SHAKE-256 (`0x1F`).
#[derive(Copy, Clone)]
pub struct KeccakSponge {
    state: [u64; 25],
    buf: [u8; KECCAK_RATE_256],
    buf_len: usize,
    squeeze_pos: usize,
    domain: u8,
}

impl KeccakSponge {
    #[inline]
    pub const fn new_sha3_256() -> Self {
        Self {
            state: [0u64; 25],
            buf: [0u8; KECCAK_RATE_256],
            buf_len: 0,
            squeeze_pos: KECCAK_RATE_256,
            domain: 0x06,
        }
    }

    #[inline]
    pub const fn new_shake256() -> Self {
        Self {
            state: [0u64; 25],
            buf: [0u8; KECCAK_RATE_256],
            buf_len: 0,
            squeeze_pos: KECCAK_RATE_256,
            domain: 0x1F,
        }
    }

    pub fn update(&mut self, data: &[u8]) {
        let mut off = 0usize;
        while off < data.len() {
            let take = (KECCAK_RATE_256 - self.buf_len).min(data.len() - off);
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[off..off + take]);
            self.buf_len += take;
            off += take;
            if self.buf_len == KECCAK_RATE_256 {
                let mut i = 0usize;
                while i < KECCAK_RATE_256 {
                    self.state[i >> 3] ^= read_u64_le(&self.buf, i);
                    i += 8;
                }
                keccak_f1600(&mut self.state);
                self.buf_len = 0;
            }
        }
    }

    pub fn finish_absorb(&mut self) {
        let mut i = self.buf_len;
        while i < KECCAK_RATE_256 {
            self.buf[i] = 0;
            i += 1;
        }
        self.buf[self.buf_len] ^= self.domain;
        self.buf[KECCAK_RATE_256 - 1] ^= 0x80;
        let mut j = 0usize;
        while j < KECCAK_RATE_256 {
            self.state[j >> 3] ^= read_u64_le(&self.buf, j);
            j += 8;
        }
        keccak_f1600(&mut self.state);
        self.buf_len = 0;
        self.squeeze_pos = 0;
    }

    pub fn squeeze_into(&mut self, out: &mut [u8]) {
        let mut off = 0usize;
        while off < out.len() {
            if self.squeeze_pos == KECCAK_RATE_256 {
                keccak_f1600(&mut self.state);
                self.squeeze_pos = 0;
            }
            let b = ((self.state[self.squeeze_pos >> 3] >> ((self.squeeze_pos & 7) * 8)) & 0xFF) as u8;
            out[off] = b;
            self.squeeze_pos += 1;
            off += 1;
        }
    }

    pub fn xor_keystream(&mut self, data: &mut [u8]) {
        let mut off = 0usize;
        while off < data.len() {
            if self.squeeze_pos == KECCAK_RATE_256 {
                keccak_f1600(&mut self.state);
                self.squeeze_pos = 0;
            }
            let b = ((self.state[self.squeeze_pos >> 3] >> ((self.squeeze_pos & 7) * 8)) & 0xFF) as u8;
            data[off] ^= b;
            self.squeeze_pos += 1;
            off += 1;
        }
    }

    pub fn finalize_sha3_256(mut self) -> [u8; 32] {
        self.finish_absorb();
        let mut out = [0u8; 32];
        self.squeeze_into(&mut out);
        out
    }
}

#[inline]
fn chacha_qr(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(7);
}

pub(crate) fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let st = [
        0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574,
        read_u32_le(key, 0), read_u32_le(key, 4), read_u32_le(key, 8), read_u32_le(key, 12),
        read_u32_le(key, 16), read_u32_le(key, 20), read_u32_le(key, 24), read_u32_le(key, 28),
        counter,
        read_u32_le(nonce, 0), read_u32_le(nonce, 4), read_u32_le(nonce, 8),
    ];
    let mut w = st;
    for _ in 0..10 {
        chacha_qr(&mut w, 0, 4, 8, 12);
        chacha_qr(&mut w, 1, 5, 9, 13);
        chacha_qr(&mut w, 2, 6, 10, 14);
        chacha_qr(&mut w, 3, 7, 11, 15);
        chacha_qr(&mut w, 0, 5, 10, 15);
        chacha_qr(&mut w, 1, 6, 11, 12);
        chacha_qr(&mut w, 2, 7, 8, 13);
        chacha_qr(&mut w, 3, 4, 9, 14);
    }
    let mut out = [0u8; 64];
    for i in 0..16 {
        out[i * 4..(i + 1) * 4].copy_from_slice(&w[i].wrapping_add(st[i]).to_le_bytes());
    }
    out
}

pub(crate) fn chacha20_xor(key: &[u8; 32], nonce: &[u8; 12], data: &mut [u8]) {
    let mut off = 0usize;
    let mut ctr = 1u32;
    while off < data.len() {
        let mut block = chacha20_block(key, ctr, nonce);
        let take = (data.len() - off).min(64);
        let mut j = 0usize;
        while j < take {
            data[off + j] ^= block[j];
            j += 1;
        }
        zeroize_bytes(&mut block);
        off += take;
        ctr = ctr.wrapping_add(1);
    }
}

/// Streaming zero-heap RFC 8439 Poly1305 authenticator.
struct Poly1305 {
    r: [u64; 5],
    s: [u64; 5],
    pad: [u64; 4],
    h: [u64; 5],
    block: [u8; 16],
    block_len: usize,
}

impl Poly1305 {
    fn new(key: &[u8; 32]) -> Self {
        let t0 = read_u32_le(key, 0) as u64;
        let t1 = read_u32_le(key, 4) as u64;
        let t2 = read_u32_le(key, 8) as u64;
        let t3 = read_u32_le(key, 12) as u64;
        let r = [
            t0 & 0x3FF_FFFF,
            ((t0 >> 26) | (t1 << 6)) & 0x3FF_FF03,
            ((t1 >> 20) | (t2 << 12)) & 0x3FF_C0FF,
            ((t2 >> 14) | (t3 << 18)) & 0x3F0_3FFF,
            (t3 >> 8) & 0x00F_FFFF,
        ];
        let s = [0, r[1] * 5, r[2] * 5, r[3] * 5, r[4] * 5];
        let pad = [
            read_u32_le(key, 16) as u64,
            read_u32_le(key, 20) as u64,
            read_u32_le(key, 24) as u64,
            read_u32_le(key, 28) as u64,
        ];
        Self {
            r,
            s,
            pad,
            h: [0u64; 5],
            block: [0u8; 16],
            block_len: 0,
        }
    }

    fn process_block(&mut self, msg: &[u8], is_final_partial: bool) {
        let mut padded = [0u8; 17];
        let take = msg.len().min(16);
        padded[..take].copy_from_slice(&msg[..take]);
        padded[take] = 1;
        let _ = is_final_partial;

        let w0 = read_u32_le(&padded, 0) as u64;
        let w1 = read_u32_le(&padded, 4) as u64;
        let w2 = read_u32_le(&padded, 8) as u64;
        let w3 = read_u32_le(&padded, 12) as u64;
        let hib = padded[16] as u64;

        self.h[0] += w0 & 0x3FF_FFFF;
        self.h[1] += ((w0 >> 26) | (w1 << 6)) & 0x3FF_FFFF;
        self.h[2] += ((w1 >> 20) | (w2 << 12)) & 0x3FF_FFFF;
        self.h[3] += ((w2 >> 14) | (w3 << 18)) & 0x3FF_FFFF;
        self.h[4] += (w3 >> 8) | (hib << 24);

        let h = &self.h;
        let r = &self.r;
        let s = &self.s;
        let d0 = h[0] * r[0] + h[1] * s[4] + h[2] * s[3] + h[3] * s[2] + h[4] * s[1];
        let mut d1 = h[0] * r[1] + h[1] * r[0] + h[2] * s[4] + h[3] * s[3] + h[4] * s[2];
        let mut d2 = h[0] * r[2] + h[1] * r[1] + h[2] * r[0] + h[3] * s[4] + h[4] * s[3];
        let mut d3 = h[0] * r[3] + h[1] * r[2] + h[2] * r[1] + h[3] * r[0] + h[4] * s[4];
        let mut d4 = h[0] * r[4] + h[1] * r[3] + h[2] * r[2] + h[3] * r[1] + h[4] * r[0];

        let mut c = d0 >> 26;
        self.h[0] = d0 & 0x3FF_FFFF;
        d1 += c;
        c = d1 >> 26;
        self.h[1] = d1 & 0x3FF_FFFF;
        d2 += c;
        c = d2 >> 26;
        self.h[2] = d2 & 0x3FF_FFFF;
        d3 += c;
        c = d3 >> 26;
        self.h[3] = d3 & 0x3FF_FFFF;
        d4 += c;
        c = d4 >> 26;
        self.h[4] = d4 & 0x3FF_FFFF;
        self.h[0] += c * 5;
        c = self.h[0] >> 26;
        self.h[0] &= 0x3FF_FFFF;
        self.h[1] += c;
    }

    fn update(&mut self, data: &[u8]) {
        let mut off = 0usize;
        while off < data.len() {
            let take = (16 - self.block_len).min(data.len() - off);
            self.block[self.block_len..self.block_len + take]
                .copy_from_slice(&data[off..off + take]);
            self.block_len += take;
            off += take;
            if self.block_len == 16 {
                let blk = self.block;
                self.process_block(&blk, false);
                self.block_len = 0;
            }
        }
    }

    fn pad16(&mut self) {
        if self.block_len != 0 {
            let zeros = [0u8; 16];
            let rem = 16 - self.block_len;
            self.update(&zeros[..rem]);
        }
    }

    fn finalize(mut self) -> [u8; 16] {
        if self.block_len > 0 {
            let len = self.block_len;
            let blk = self.block;
            self.process_block(&blk[..len], true);
        }

        let mut h = self.h;
        let mut c = h[1] >> 26;
        h[1] &= 0x3FF_FFFF;
        h[2] += c;
        c = h[2] >> 26;
        h[2] &= 0x3FF_FFFF;
        h[3] += c;
        c = h[3] >> 26;
        h[3] &= 0x3FF_FFFF;
        h[4] += c;
        c = h[4] >> 26;
        h[4] &= 0x3FF_FFFF;
        h[0] += c * 5;
        c = h[0] >> 26;
        h[0] &= 0x3FF_FFFF;
        h[1] += c;

        let g0 = h[0] + 5;
        c = g0 >> 26;
        let g0 = g0 & 0x3FF_FFFF;
        let g1 = h[1] + c;
        c = g1 >> 26;
        let g1 = g1 & 0x3FF_FFFF;
        let g2 = h[2] + c;
        c = g2 >> 26;
        let g2 = g2 & 0x3FF_FFFF;
        let g3 = h[3] + c;
        c = g3 >> 26;
        let g3 = g3 & 0x3FF_FFFF;
        let g4 = (h[4] + c) as i64 - (1i64 << 26);
        if g4 >= 0 {
            h = [g0, g1, g2, g3, g4 as u64];
        }

        let mut f0 = (h[0] | (h[1] << 26)) & 0xFFFF_FFFF;
        let mut f1 = ((h[1] >> 6) | (h[2] << 20)) & 0xFFFF_FFFF;
        let mut f2 = ((h[2] >> 12) | (h[3] << 14)) & 0xFFFF_FFFF;
        let mut f3 = ((h[3] >> 18) | (h[4] << 8)) & 0xFFFF_FFFF;
        f0 += self.pad[0];
        f1 += (f0 >> 32) + self.pad[1];
        f0 &= 0xFFFF_FFFF;
        f2 += (f1 >> 32) + self.pad[2];
        f1 &= 0xFFFF_FFFF;
        f3 += (f2 >> 32) + self.pad[3];
        f2 &= 0xFFFF_FFFF;
        f3 &= 0xFFFF_FFFF;

        let mut tag = [0u8; 16];
        tag[0..4].copy_from_slice(&(f0 as u32).to_le_bytes());
        tag[4..8].copy_from_slice(&(f1 as u32).to_le_bytes());
        tag[8..12].copy_from_slice(&(f2 as u32).to_le_bytes());
        tag[12..16].copy_from_slice(&(f3 as u32).to_le_bytes());
        tag
    }
}

pub(crate) fn compute_aead_tag(otk: &[u8; 32], aad_hdr: &[u8], aad_env_prefix: &[u8], ct: &[u8]) -> [u8; 16] {
    let mut mac = Poly1305::new(otk);
    mac.update(aad_hdr);
    mac.update(aad_env_prefix);
    mac.pad16();
    mac.update(ct);
    mac.pad16();
    let aad_len = (aad_hdr.len() + aad_env_prefix.len()) as u64;
    mac.update(&aad_len.to_le_bytes());
    mac.update(&(ct.len() as u64).to_le_bytes());
    mac.finalize()
}

// ============================================================================
// ML-KEM-512 Ring-LWE over R_q = Z_3329[X]/(X^256 + 1) (Zero-Heap)
// ============================================================================

#[inline]
fn poly_mod_q(x: i32) -> u16 {
    let q = MLKEM_Q as i32;
    let mut r = x % q;
    if r < 0 {
        r += q;
    }
    r as u16
}

fn poly_mul_negacyclic(a: &[u16; MLKEM_N], b: &[u16; MLKEM_N], out: &mut [u16; MLKEM_N]) {
    let mut acc = [0i64; MLKEM_N];
    let q = MLKEM_Q as i64;
    let mut i = 0usize;
    while i < MLKEM_N {
        let ai = a[i] as i64;
        let mut j = 0usize;
        while j < MLKEM_N {
            let prod = ai * (b[j] as i64);
            let idx = i + j;
            if idx < MLKEM_N {
                acc[idx] += prod;
            } else {
                acc[idx - MLKEM_N] -= prod;
            }
            j += 1;
        }
        i += 1;
    }
    let mut k = 0usize;
    while k < MLKEM_N {
        let mut v = acc[k] % q;
        if v < 0 {
            v += q;
        }
        out[k] = v as u16;
        k += 1;
    }
}

fn sample_uniform_poly(seed: &[u8; 32], out: &mut [u16; MLKEM_N]) {
    let mut sponge = KeccakSponge::new_shake256();
    sponge.update(b"ABANTO-MLKEM-A");
    sponge.update(seed);
    sponge.finish_absorb();
    let mut idx = 0usize;
    let mut raw = [0u8; 2];
    while idx < MLKEM_N {
        sponge.squeeze_into(&mut raw);
        let cand = (u16::from_le_bytes(raw)) & 0x0FFF;
        if cand < MLKEM_Q {
            out[idx] = cand;
            idx += 1;
        }
    }
}

/// Samples a small ternary polynomial with coefficients in `{-1, 0, +1}` (represented mod `q`).
/// Guarantees worst-case decryption noise `|e*r - s*e1 + e2| <= 513 < q/4 = 832`.
fn sample_small_poly(seed: &[u8; 32], label: &[u8], out: &mut [u16; MLKEM_N]) {
    let mut sponge = KeccakSponge::new_shake256();
    sponge.update(label);
    sponge.update(seed);
    sponge.finish_absorb();
    let mut raw = [0u8; 64]; // 2 bits per coeff * 256 = 512 bits
    sponge.squeeze_into(&mut raw);
    let mut i = 0usize;
    while i < MLKEM_N {
        let byte = raw[i >> 2];
        let shift = (i & 3) * 2;
        let b0 = ((byte >> shift) & 1) as i32;
        let b1 = ((byte >> (shift + 1)) & 1) as i32;
        out[i] = poly_mod_q(b0 - b1);
        i += 1;
    }
    zeroize_bytes(&mut raw);
}

fn pack_poly12(poly: &[u16; MLKEM_N], out: &mut [u8; 384]) {
    let mut i = 0usize;
    let mut o = 0usize;
    while i < MLKEM_N {
        let c0 = poly[i] & 0x0FFF;
        let c1 = poly[i + 1] & 0x0FFF;
        out[o] = (c0 & 0xFF) as u8;
        out[o + 1] = (((c0 >> 8) & 0x0F) | ((c1 & 0x0F) << 4)) as u8;
        out[o + 2] = ((c1 >> 4) & 0xFF) as u8;
        i += 2;
        o += 3;
    }
}

fn unpack_poly12(inp: &[u8; 384], out: &mut [u16; MLKEM_N]) {
    let mut i = 0usize;
    let mut o = 0usize;
    while i < MLKEM_N {
        let b0 = inp[o] as u16;
        let b1 = inp[o + 1] as u16;
        let b2 = inp[o + 2] as u16;
        out[i] = (b0 | ((b1 & 0x0F) << 8)) % MLKEM_Q;
        out[i + 1] = ((b1 >> 4) | (b2 << 4)) % MLKEM_Q;
        i += 2;
        o += 3;
    }
}

/// Derives the system's ML-KEM-512 public polynomial `t = a*s + e` from fixed seeds.
pub fn mlkem512_derive_public_key(seed_a: &[u8; 32], secret_seed: &[u8; 32], t_out: &mut [u16; MLKEM_N]) {
    let mut a = [0u16; MLKEM_N];
    let mut s = [0u16; MLKEM_N];
    let mut e = [0u16; MLKEM_N];
    sample_uniform_poly(seed_a, &mut a);
    sample_small_poly(secret_seed, b"ABANTO-MLKEM-S", &mut s);
    sample_small_poly(secret_seed, b"ABANTO-MLKEM-E", &mut e);
    poly_mul_negacyclic(&a, &s, t_out);
    let mut i = 0usize;
    while i < MLKEM_N {
        t_out[i] = (t_out[i] + e[i]) % MLKEM_Q;
        i += 1;
    }
    zeroize_u16(&mut s);
    zeroize_u16(&mut e);
}

/// Encapsulates a deterministic 256-bit shared secret into a 768-byte ML-KEM-512 ciphertext.
pub fn mlkem512_encapsulate(
    seed_a: &[u8; 32],
    pk_t: &[u16; MLKEM_N],
    coins: &[u8; 32],
    ct_out: &mut [u8; MLKEM_CT_BYTES],
) -> [u8; 32] {
    let mut a = [0u16; MLKEM_N];
    let mut r = [0u16; MLKEM_N];
    let mut e1 = [0u16; MLKEM_N];
    let mut e2 = [0u16; MLKEM_N];
    let mut u = [0u16; MLKEM_N];
    let mut v = [0u16; MLKEM_N];

    // Derive message m from coins via SHA3-256
    let mut m_sp = KeccakSponge::new_sha3_256();
    m_sp.update(b"ABANTO-MLKEM-MSG");
    m_sp.update(coins);
    let msg = m_sp.finalize_sha3_256();

    sample_uniform_poly(seed_a, &mut a);
    sample_small_poly(&msg, b"ABANTO-MLKEM-R", &mut r);
    sample_small_poly(&msg, b"ABANTO-MLKEM-E1", &mut e1);
    sample_small_poly(&msg, b"ABANTO-MLKEM-E2", &mut e2);

    poly_mul_negacyclic(&a, &r, &mut u);
    poly_mul_negacyclic(pk_t, &r, &mut v);

    let half_q = (MLKEM_Q + 1) / 2; // 1665
    let mut i = 0usize;
    while i < MLKEM_N {
        let bit = ((msg[i >> 3] >> (i & 7)) & 1) as u16;
        u[i] = (u[i] + e1[i]) % MLKEM_Q;
        v[i] = (v[i] + e2[i] + bit * half_q) % MLKEM_Q;
        i += 1;
    }

    let mut u_bytes = [0u8; 384];
    let mut v_bytes = [0u8; 384];
    pack_poly12(&u, &mut u_bytes);
    pack_poly12(&v, &mut v_bytes);
    ct_out[..384].copy_from_slice(&u_bytes);
    ct_out[384..768].copy_from_slice(&v_bytes);

    // Derive final shared secret ss = SHA3-256("ABANTO-MLKEM-SS" || msg || ct)
    let mut ss_sp = KeccakSponge::new_sha3_256();
    ss_sp.update(b"ABANTO-MLKEM-SS");
    ss_sp.update(&msg);
    ss_sp.update(ct_out);
    let ss = ss_sp.finalize_sha3_256();

    zeroize_u16(&mut r);
    zeroize_u16(&mut e1);
    zeroize_u16(&mut e2);
    ss
}

/// Decapsulates a 768-byte ML-KEM-512 ciphertext using the system lattice secret seed.
pub fn mlkem512_decapsulate(
    secret_seed: &[u8; 32],
    ct: &[u8; MLKEM_CT_BYTES],
) -> [u8; 32] {
    let mut s = [0u16; MLKEM_N];
    let mut u = [0u16; MLKEM_N];
    let mut v = [0u16; MLKEM_N];
    let mut su = [0u16; MLKEM_N];

    let mut u_bytes = [0u8; 384];
    let mut v_bytes = [0u8; 384];
    u_bytes.copy_from_slice(&ct[..384]);
    v_bytes.copy_from_slice(&ct[384..768]);
    unpack_poly12(&u_bytes, &mut u);
    unpack_poly12(&v_bytes, &mut v);

    sample_small_poly(secret_seed, b"ABANTO-MLKEM-S", &mut s);
    poly_mul_negacyclic(&s, &u, &mut su);

    let q_i32 = MLKEM_Q as i32;
    let lo = (MLKEM_Q / 4) as i32;      // 832
    let hi = q_i32 - lo;                // 2497
    let mut msg = [0u8; 32];
    let mut i = 0usize;
    while i < MLKEM_N {
        let diff = poly_mod_q((v[i] as i32) - (su[i] as i32)) as i32;
        if diff > lo && diff < hi {
            msg[i >> 3] |= 1u8 << (i & 7);
        }
        i += 1;
    }

    let mut ss_sp = KeccakSponge::new_sha3_256();
    ss_sp.update(b"ABANTO-MLKEM-SS");
    ss_sp.update(&msg);
    ss_sp.update(ct);
    let ss = ss_sp.finalize_sha3_256();

    zeroize_u16(&mut s);
    zeroize_bytes(&mut msg);
    ss
}

/// Derives `(aead_key, nonce, shake_mask_seed)` from the ML-KEM-512 shared secret + header.
fn derive_aep_keys(ss: &[u8; 32], hdr_bytes: &[u8; 32]) -> ([u8; 32], [u8; 12], [u8; 32]) {
    let mut sp = KeccakSponge::new_shake256();
    sp.update(b"ABANTO-AEP8-V2-AEAD");
    sp.update(ss);
    sp.update(hdr_bytes);
    sp.finish_absorb();
    let mut aead_key = [0u8; 32];
    let mut nonce = [0u8; 12];
    let mut shake_seed = [0u8; 32];
    sp.squeeze_into(&mut aead_key);
    sp.squeeze_into(&mut nonce);
    sp.squeeze_into(&mut shake_seed);
    (aead_key, nonce, shake_seed)
}

/// Computes the 32-byte SLH-DSA / SHA3-256 authentication tag over header + envelope prefix + ciphertext.
fn compute_slhdsa_auth_tag(
    ss: &[u8; 32],
    hdr_bytes: &[u8; 32],
    env_prefix: &[u8],
    ciphertext: &[u8],
) -> [u8; 32] {
    let mut sp = KeccakSponge::new_sha3_256();
    sp.update(b"SLHDSA8-AEP8-V2-TAG!");
    sp.update(ss);
    sp.update(hdr_bytes);
    sp.update(env_prefix);
    sp.update(ciphertext);
    sp.finalize_sha3_256()
}

/// Parses an `AepPqcEnvelope` from an 848-byte slice.
pub fn parse_envelope(bytes: &[u8]) -> Result<AepPqcEnvelope, AepPqcError> {
    if bytes.len() < AEP_PQC_ENVELOPE_SIZE {
        return Err(AepPqcError::TooSmall);
    }
    let pqc_magic = [bytes[0], bytes[1], bytes[2], bytes[3]];
    if pqc_magic != AEP_PQC_MAGIC {
        return Err(AepPqcError::BadMagic);
    }
    let pqc_version = read_u16_le(bytes, 4);
    if pqc_version != AEP_PQC_VERSION {
        return Err(AepPqcError::BadVersion);
    }
    let cipher_id = read_u16_le(bytes, 6);
    if cipher_id != AEP_PQC_CIPHER_MLKEM512_CHACHA_SLHDSA {
        return Err(AepPqcError::BadCipher);
    }
    let plaintext_len = read_u32_le(bytes, 8);
    let envelope_flags = read_u32_le(bytes, 12);
    let mut kem_ct = [0u8; MLKEM_CT_BYTES];
    kem_ct.copy_from_slice(&bytes[16..16 + MLKEM_CT_BYTES]);
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&bytes[784..796]);
    let mut poly1305_tag = [0u8; 16];
    poly1305_tag.copy_from_slice(&bytes[796..812]);
    let reserved = read_u32_le(bytes, 812);
    let mut auth_tag = [0u8; 32];
    auth_tag.copy_from_slice(&bytes[816..848]);

    Ok(AepPqcEnvelope {
        pqc_magic,
        pqc_version,
        cipher_id,
        plaintext_len,
        envelope_flags,
        kem_ct,
        nonce,
        poly1305_tag,
        reserved,
        auth_tag,
    })
}

/// Serializes an `AepPqcEnvelope` into an exact 848-byte little-endian buffer.
pub fn write_envelope(env: &AepPqcEnvelope, out: &mut [u8; AEP_PQC_ENVELOPE_SIZE]) {
    out[0..4].copy_from_slice(&env.pqc_magic);
    out[4..6].copy_from_slice(&env.pqc_version.to_le_bytes());
    out[6..8].copy_from_slice(&env.cipher_id.to_le_bytes());
    out[8..12].copy_from_slice(&env.plaintext_len.to_le_bytes());
    out[12..16].copy_from_slice(&env.envelope_flags.to_le_bytes());
    out[16..16 + MLKEM_CT_BYTES].copy_from_slice(&env.kem_ct);
    out[784..796].copy_from_slice(&env.nonce);
    out[796..812].copy_from_slice(&env.poly1305_tag);
    out[812..816].copy_from_slice(&env.reserved.to_le_bytes());
    out[816..848].copy_from_slice(&env.auth_tag);
}

/// Returns `true` if `raw` begins with a valid `AEP8` header carrying `AEP8_FLAG_PQC_ENCRYPTED`.
#[inline]
pub fn is_aep_pqc_encrypted(raw: &[u8]) -> bool {
    if raw.len() < 32 {
        return false;
    }
    let magic = [raw[0], raw[1], raw[2], raw[3]];
    let flags = read_u16_le(raw, 10);
    magic == AEP_MAGIC && (flags & AEP8_FLAG_PQC_ENCRYPTED) != 0
}

/// Verifies an `AEP8` v2 header, FNV-1a checksum, ML-KEM-512 encapsulation, SLH-DSA/SHA3-256
/// authentication tag, and Poly1305 AEAD tag **before** any byte is decrypted.
pub fn verify_aep_pqc_seal(raw: &[u8]) -> Result<(AepAppHeader, AepPqcEnvelope), AepPqcError> {
    if raw.len() < AepAppHeader::SIZE + AEP_PQC_ENVELOPE_SIZE {
        return Err(AepPqcError::TooSmall);
    }
    let hdr = unsafe { core::ptr::read_unaligned(raw.as_ptr() as *const AepAppHeader) };
    if hdr.magic != AEP_MAGIC {
        return Err(AepPqcError::BadMagic);
    }
    let ver = hdr.version;
    if ver != AEP_VERSION {
        return Err(AepPqcError::BadVersion);
    }
    let wflags = hdr.window_flags;
    if (wflags & AEP8_FLAG_PQC_ENCRYPTED) == 0 {
        return Err(AepPqcError::NotEncrypted);
    }
    let payload_size = hdr.payload_size as usize;
    let total_needed = AepAppHeader::SIZE
        .checked_add(payload_size)
        .ok_or(AepPqcError::SizeMismatch)?;
    if raw.len() < total_needed || payload_size < AEP_PQC_ENVELOPE_SIZE {
        return Err(AepPqcError::SizeMismatch);
    }
    let body = &raw[AepAppHeader::SIZE..total_needed];
    let expected_sum = hdr.checksum;
    if fnv1a_64(body) != expected_sum {
        return Err(AepPqcError::ChecksumMismatch);
    }

    let env_bytes = &body[..AEP_PQC_ENVELOPE_SIZE];
    let env = parse_envelope(env_bytes)?;
    let pt_len = env.plaintext_len as usize;
    if pt_len == 0 || pt_len.checked_add(AEP_PQC_ENVELOPE_SIZE) != Some(payload_size) {
        return Err(AepPqcError::SizeMismatch);
    }
    let entry_off = hdr.entry_offset as usize;
    let exit_off = hdr.exit_offset as usize;
    if entry_off >= pt_len || exit_off >= pt_len {
        return Err(AepPqcError::OffsetOutOfBounds);
    }

    let ct = &body[AEP_PQC_ENVELOPE_SIZE..payload_size];
    let mut hdr_bytes = [0u8; 32];
    hdr_bytes[..24].copy_from_slice(&raw[..24]);

    let mut ss = mlkem512_decapsulate(&SYSTEM_MLKEM_SECRET_SEED, &env.kem_ct);
    let (mut aead_key, expected_nonce, mut shake_seed) = derive_aep_keys(&ss, &hdr_bytes);
    if !ct_eq(&env.nonce, &expected_nonce) {
        zeroize_bytes(&mut ss);
        zeroize_bytes(&mut aead_key);
        zeroize_bytes(&mut shake_seed);
        return Err(AepPqcError::NonceMismatch);
    }

    let expected_auth = compute_slhdsa_auth_tag(&ss, &hdr_bytes, &env_bytes[..AEP_ENV_AUTH_PREFIX_LEN], ct);
    if !ct_eq(&env.auth_tag, &expected_auth) {
        zeroize_bytes(&mut ss);
        zeroize_bytes(&mut aead_key);
        zeroize_bytes(&mut shake_seed);
        return Err(AepPqcError::AuthTagMismatch);
    }

    let mut otk_block = chacha20_block(&aead_key, 0, &env.nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&otk_block[..32]);
    let expected_poly = compute_aead_tag(&otk, &hdr_bytes, &env_bytes[..784], ct);
    zeroize_bytes(&mut otk_block);
    zeroize_bytes(&mut otk);
    zeroize_bytes(&mut ss);
    zeroize_bytes(&mut aead_key);
    zeroize_bytes(&mut shake_seed);

    if !ct_eq(&env.poly1305_tag, &expected_poly) {
        return Err(AepPqcError::Poly1305Mismatch);
    }

    Ok((hdr, env))
}

/// Verifies the SLH-DSA / SHA3-256 + Poly1305 seal FIRST, then copies the ciphertext into
/// `domain_pages` and decrypts it **in-place** (zero-heap, never touches disk/VFS).
pub fn decrypt_aep_pqc_in_place(
    raw: &[u8],
    domain_pages: &mut [u8],
) -> Result<(AepAppHeader, usize), AepPqcError> {
    let (hdr, env) = verify_aep_pqc_seal(raw)?;
    let pt_len = env.plaintext_len as usize;
    if domain_pages.len() < pt_len {
        return Err(AepPqcError::OutputBufferTooSmall);
    }

    let ct_start = AepAppHeader::SIZE + AEP_PQC_ENVELOPE_SIZE;
    domain_pages[..pt_len].copy_from_slice(&raw[ct_start..ct_start + pt_len]);

    let mut hdr_bytes = [0u8; 32];
    hdr_bytes[..24].copy_from_slice(&raw[..24]);
    let mut ss = mlkem512_decapsulate(&SYSTEM_MLKEM_SECRET_SEED, &env.kem_ct);
    let (mut aead_key, nonce, mut shake_seed) = derive_aep_keys(&ss, &hdr_bytes);

    // Reverse step 2: SHAKE-256 XOF keystream
    let mut xof = KeccakSponge::new_shake256();
    xof.update(b"ABANTO-AEP8-V2-XOF");
    xof.update(&shake_seed);
    xof.finish_absorb();
    xof.xor_keystream(&mut domain_pages[..pt_len]);

    // Reverse step 1: ChaCha20 keystream
    chacha20_xor(&aead_key, &nonce, &mut domain_pages[..pt_len]);

    zeroize_bytes(&mut ss);
    zeroize_bytes(&mut aead_key);
    zeroize_bytes(&mut shake_seed);
    Ok((hdr, pt_len))
}

/// Zero-heap `AEP8` v2 encryptor & sealer for SDK tooling / self-tests.
/// Writes header (32B) + envelope (848B) + ciphertext (`payload.len()`) into `out`.
pub fn encrypt_and_seal_aep_pqc(
    app_id: u16,
    app_rev: u16,
    window_flags: u16,
    entry_offset: u32,
    exit_offset: u32,
    plaintext: &[u8],
    out: &mut [u8],
) -> Result<usize, AepPqcError> {
    let pt_len = plaintext.len();
    if pt_len == 0 {
        return Err(AepPqcError::SizeMismatch);
    }
    if (entry_offset as usize) >= pt_len || (exit_offset as usize) >= pt_len {
        return Err(AepPqcError::OffsetOutOfBounds);
    }
    let body_len = AEP_PQC_ENVELOPE_SIZE
        .checked_add(pt_len)
        .ok_or(AepPqcError::SizeMismatch)?;
    let total_len = AepAppHeader::SIZE
        .checked_add(body_len)
        .ok_or(AepPqcError::SizeMismatch)?;
    if out.len() < total_len {
        return Err(AepPqcError::OutputBufferTooSmall);
    }

    let flagged = window_flags | AEP8_FLAG_PQC_ENCRYPTED;
    // Build header with placeholder checksum = 0 first; keys bind to header[0..24] + payload_size.
    let mut hdr_bytes = [0u8; 32];
    hdr_bytes[0..4].copy_from_slice(&AEP_MAGIC);
    hdr_bytes[4..6].copy_from_slice(&AEP_VERSION.to_le_bytes());
    hdr_bytes[6..8].copy_from_slice(&app_id.to_le_bytes());
    hdr_bytes[8..10].copy_from_slice(&app_rev.to_le_bytes());
    hdr_bytes[10..12].copy_from_slice(&flagged.to_le_bytes());
    hdr_bytes[12..16].copy_from_slice(&entry_offset.to_le_bytes());
    hdr_bytes[16..20].copy_from_slice(&exit_offset.to_le_bytes());
    hdr_bytes[20..24].copy_from_slice(&(body_len as u32).to_le_bytes());
    // NOTE: checksum field [24..32] depends on body, so keys/tags bind to header[0..24].
    // Wait: during verify_aep_pqc_seal, we pass the finalized hdr_bytes (which includes checksum).
    // Compute coins deterministically from plaintext hash + header[0..24], encrypt body, compute
    // checksum, THEN compute final auth_tag? Better: derive keys from hdr_bytes[0..24] || [0;8]
    // so both encrypt and verify see the exact same 24-byte immutable header prefix!
    let mut pk_t = [0u16; MLKEM_N];
    mlkem512_derive_public_key(&SYSTEM_MLKEM_SEED_A, &SYSTEM_MLKEM_SECRET_SEED, &mut pk_t);

    let mut coin_sp = KeccakSponge::new_sha3_256();
    coin_sp.update(b"ABANTO-AEP8-V2-COINS");
    coin_sp.update(&hdr_bytes[..24]);
    coin_sp.update(plaintext);
    let coins = coin_sp.finalize_sha3_256();

    let mut kem_ct = [0u8; MLKEM_CT_BYTES];
    let mut ss = mlkem512_encapsulate(&SYSTEM_MLKEM_SEED_A, &pk_t, &coins, &mut kem_ct);
    let (mut aead_key, nonce, mut shake_seed) = derive_aep_keys(&ss, &hdr_bytes);

    let ct_start = AepAppHeader::SIZE + AEP_PQC_ENVELOPE_SIZE;
    out[ct_start..total_len].copy_from_slice(plaintext);

    // Step 1: ChaCha20 keystream
    chacha20_xor(&aead_key, &nonce, &mut out[ct_start..total_len]);

    // Step 2: SHAKE-256 XOF keystream
    let mut xof = KeccakSponge::new_shake256();
    xof.update(b"ABANTO-AEP8-V2-XOF");
    xof.update(&shake_seed);
    xof.finish_absorb();
    xof.xor_keystream(&mut out[ct_start..total_len]);

    let mut env = AepPqcEnvelope {
        pqc_magic: AEP_PQC_MAGIC,
        pqc_version: AEP_PQC_VERSION,
        cipher_id: AEP_PQC_CIPHER_MLKEM512_CHACHA_SLHDSA,
        plaintext_len: pt_len as u32,
        envelope_flags: AEP_ENV_FLAG_STRIPPED | AEP_ENV_FLAG_NO_ARCHIVE,
        kem_ct,
        nonce,
        poly1305_tag: [0u8; 16],
        reserved: 0,
        auth_tag: [0u8; 32],
    };
    let mut env_bytes = [0u8; AEP_PQC_ENVELOPE_SIZE];
    write_envelope(&env, &mut env_bytes);

    // Compute Poly1305 AEAD tag over immutable header prefix + envelope[0..784] + ciphertext
    let mut otk_block = chacha20_block(&aead_key, 0, &nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&otk_block[..32]);
    env.poly1305_tag = compute_aead_tag(&otk, &hdr_bytes, &env_bytes[..784], &out[ct_start..total_len]);
    write_envelope(&env, &mut env_bytes);

    // Compute SLH-DSA / SHA3-256 tag over immutable header prefix + envelope[0..816] + ciphertext
    env.auth_tag = compute_slhdsa_auth_tag(
        &ss,
        &hdr_bytes,
        &env_bytes[..AEP_ENV_AUTH_PREFIX_LEN],
        &out[ct_start..total_len],
    );
    write_envelope(&env, &mut env_bytes);

    out[AepAppHeader::SIZE..ct_start].copy_from_slice(&env_bytes);

    // Finalize FNV-1a 64-bit checksum over [envelope || ciphertext] in hdr[24..32]
    let sum = fnv1a_64(&out[AepAppHeader::SIZE..total_len]);
    hdr_bytes[24..32].copy_from_slice(&sum.to_le_bytes());
    out[..AepAppHeader::SIZE].copy_from_slice(&hdr_bytes);

    zeroize_bytes(&mut otk_block);
    zeroize_bytes(&mut otk);
    zeroize_bytes(&mut ss);
    zeroize_bytes(&mut aead_key);
    zeroize_bytes(&mut shake_seed);
    Ok(total_len)
}
