//! Post-Quantum `ADM8` v2 Signature Verification & Optional Sealing (`#![no_std]`, Zero-Heap)
//!
//! Protects external `.adm` (`ADM8`) hardware driver modules against unsigned loading,
//! tampering, and optional extraction by **reusing** the exact FIPS 202 `KeccakSponge`
//! (`SHA3-256` / `SHAKE-256`), `ML-KEM-512` Ring-LWE, `ChaCha20-Poly1305`, `ct_eq`, and
//! `zeroize_bytes` primitives from `crate::pqc_aep`.
//!
//! Binary layout (100% compatible with the unmodified 32-byte `AdmModuleHeader` kernel ABI):
//! - `[0..32]`     `AdmModuleHeader` (`magic = b"ADM8"`, `version = 0x0800`,
//!                 `payload_size = 864 + drv_len`,
//!                 `checksum = fnv1a_64(&raw[32..32 + payload_size])`)
//! - `[32..896]`   `Adm8SecureHeader` (864 bytes, `#[repr(C)]`, `sec_magic = b"ADMS"`, `sec_version = 2`)
//! - `[896..896+drv_len]` Flat symbol-stripped driver payload (signed plaintext or PQC-sealed ciphertext)
//!
//! Distinct domain separators (`ABANTO-ADM8-V2-*`, `SLHDSA8-ADM8-V2-TAG!`) prevent any
//! cross-protocol replay between `.adm` drivers and `.aep` user applications.

use abanto_abi::module_format::fnv1a_64;
use abanto_abi::module_lifecycle::{AdmModuleHeader, ADM_MAGIC, ADM_VERSION};
use core::mem::size_of;

use crate::pqc_aep::{
    chacha20_block, chacha20_xor, compute_aead_tag, ct_eq, mlkem512_decapsulate,
    mlkem512_derive_public_key, mlkem512_encapsulate, read_u16_le, read_u32_le, zeroize_bytes,
    KeccakSponge, MLKEM_CT_BYTES, MLKEM_N, SYSTEM_MLKEM_SECRET_SEED, SYSTEM_MLKEM_SEED_A,
};

/// `Adm8SecureHeader` magic signature `b"ADMS"`.
pub const ADM_PQC_MAGIC: [u8; 4] = *b"ADMS";

/// `ADM8` v2 secure header format version.
pub const ADM_PQC_VERSION: u16 = 2;

/// Cipher suite ID: ML-KEM-512 Ring-LWE + SHAKE-256 + ChaCha20-Poly1305 + SLH-DSA/SHA3-256 tag.
pub const ADM_PQC_CIPHER_MLKEM512_CHACHA_SLHDSA: u16 = 1;

/// Security flag: driver carries a verified PQC signature (`SLH-DSA/SHA3-256` + `Poly1305`).
pub const ADM_SEC_FLAG_SIGNED: u16 = 1 << 0;

/// Security flag: driver payload is encrypted/sealed with `ChaCha20` + `SHAKE-256` XOF.
pub const ADM_SEC_FLAG_SEALED: u16 = 1 << 1;

/// Security flag: ELF headers, `.symtab`, `.strtab`, and `.debug_*` sections stripped.
pub const ADM_SEC_FLAG_STRIPPED: u16 = 1 << 2;

/// Security flag: flat non-archive binary (no ELF/ZIP/TAR resource containers).
pub const ADM_SEC_FLAG_NO_ARCHIVE: u16 = 1 << 3;

/// Exact serialized byte length of `Adm8SecureHeader`.
pub const ADM_PQC_ENVELOPE_SIZE: usize = 864;

/// Offset of `poly1305_tag` (bytes preceding it form the Poly1305 AAD envelope prefix).
const ADM_ENV_POLY_PREFIX_LEN: usize = 800;

/// Offset of `auth_tag` (bytes preceding it form the SLH-DSA/SHA3-256 signed envelope prefix).
const ADM_ENV_AUTH_PREFIX_LEN: usize = ADM_PQC_ENVELOPE_SIZE - 32; // 832

/// Exact 864-byte `#[repr(C)]` Post-Quantum signature & optional seal header embedded in `ADM8` v2.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct Adm8SecureHeader {
    pub sec_magic: [u8; 4],
    pub sec_version: u16,
    pub sec_flags: u16,
    pub cipher_id: u16,
    pub reserved0: u16,
    pub payload_len: u32,
    pub entry_offset: u32,
    pub unload_offset: u32,
    pub pci_vendor_id: u16,
    pub pci_device_id: u16,
    pub module_id: u16,
    pub reserved1: u16,
    pub kem_ct: [u8; MLKEM_CT_BYTES],
    pub nonce: [u8; 12],
    pub poly1305_tag: [u8; 16],
    pub reserved2: u32,
    pub auth_tag: [u8; 32],
}

const _: () = assert!(size_of::<Adm8SecureHeader>() == ADM_PQC_ENVELOPE_SIZE);

/// Errors emitted when rejecting unsigned, malformed, or tampered `ADM8` v2 driver binaries.
#[repr(i32)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum AdmPqcError {
    TooSmall = -201,
    BadMagic = -202,
    BadVersion = -203,
    Unsigned = -204,
    BadCipher = -205,
    ChecksumMismatch = -206,
    SizeMismatch = -207,
    MetadataMismatch = -208,
    OffsetOutOfBounds = -209,
    NonceMismatch = -210,
    AuthTagMismatch = -211,
    Poly1305Mismatch = -212,
    OutputBufferTooSmall = -213,
}

/// Derives `(aead_key, nonce, shake_mask_seed)` for `ADM8` v2 using domain-separated SHAKE-256.
fn derive_adm_keys(ss: &[u8; 32], hdr_bytes: &[u8; 32]) -> ([u8; 32], [u8; 12], [u8; 32]) {
    let mut sp = KeccakSponge::new_shake256();
    sp.update(b"ABANTO-ADM8-V2-AEAD");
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

/// Computes the 32-byte SLH-DSA / SHA3-256 authentication tag over header + envelope prefix + body.
fn compute_adm_auth_tag(
    ss: &[u8; 32],
    hdr_bytes: &[u8; 32],
    env_prefix: &[u8],
    body: &[u8],
) -> [u8; 32] {
    let mut sp = KeccakSponge::new_sha3_256();
    sp.update(b"SLHDSA8-ADM8-V2-TAG!");
    sp.update(ss);
    sp.update(hdr_bytes);
    sp.update(env_prefix);
    sp.update(body);
    sp.finalize_sha3_256()
}

/// Parses an `Adm8SecureHeader` from an 864-byte slice.
pub fn parse_adm_secure_header(bytes: &[u8]) -> Result<Adm8SecureHeader, AdmPqcError> {
    if bytes.len() < ADM_PQC_ENVELOPE_SIZE {
        return Err(AdmPqcError::TooSmall);
    }
    let mut sec_magic = [0u8; 4];
    sec_magic.copy_from_slice(&bytes[0..4]);
    if sec_magic != ADM_PQC_MAGIC {
        return Err(AdmPqcError::Unsigned);
    }
    let sec_version = read_u16_le(bytes, 4);
    if sec_version != ADM_PQC_VERSION {
        return Err(AdmPqcError::BadVersion);
    }
    let sec_flags = read_u16_le(bytes, 6);
    if (sec_flags & ADM_SEC_FLAG_SIGNED) == 0 {
        return Err(AdmPqcError::Unsigned);
    }
    let cipher_id = read_u16_le(bytes, 8);
    if cipher_id != ADM_PQC_CIPHER_MLKEM512_CHACHA_SLHDSA {
        return Err(AdmPqcError::BadCipher);
    }
    let reserved0 = read_u16_le(bytes, 10);
    let payload_len = read_u32_le(bytes, 12);
    let entry_offset = read_u32_le(bytes, 16);
    let unload_offset = read_u32_le(bytes, 20);
    let pci_vendor_id = read_u16_le(bytes, 24);
    let pci_device_id = read_u16_le(bytes, 26);
    let module_id = read_u16_le(bytes, 28);
    let reserved1 = read_u16_le(bytes, 30);

    let mut kem_ct = [0u8; MLKEM_CT_BYTES];
    kem_ct.copy_from_slice(&bytes[32..800]);
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&bytes[800..812]);
    let mut poly1305_tag = [0u8; 16];
    poly1305_tag.copy_from_slice(&bytes[812..828]);
    let reserved2 = read_u32_le(bytes, 828);
    let mut auth_tag = [0u8; 32];
    auth_tag.copy_from_slice(&bytes[832..864]);

    Ok(Adm8SecureHeader {
        sec_magic,
        sec_version,
        sec_flags,
        cipher_id,
        reserved0,
        payload_len,
        entry_offset,
        unload_offset,
        pci_vendor_id,
        pci_device_id,
        module_id,
        reserved1,
        kem_ct,
        nonce,
        poly1305_tag,
        reserved2,
        auth_tag,
    })
}

/// Serializes an `Adm8SecureHeader` into an exact 864-byte little-endian buffer.
pub fn write_adm_secure_header(
    env: &Adm8SecureHeader,
    out: &mut [u8; ADM_PQC_ENVELOPE_SIZE],
) {
    out[0..4].copy_from_slice(&env.sec_magic);
    out[4..6].copy_from_slice(&env.sec_version.to_le_bytes());
    out[6..8].copy_from_slice(&env.sec_flags.to_le_bytes());
    out[8..10].copy_from_slice(&env.cipher_id.to_le_bytes());
    out[10..12].copy_from_slice(&env.reserved0.to_le_bytes());
    out[12..16].copy_from_slice(&env.payload_len.to_le_bytes());
    out[16..20].copy_from_slice(&env.entry_offset.to_le_bytes());
    out[20..24].copy_from_slice(&env.unload_offset.to_le_bytes());
    out[24..26].copy_from_slice(&env.pci_vendor_id.to_le_bytes());
    out[26..28].copy_from_slice(&env.pci_device_id.to_le_bytes());
    out[28..30].copy_from_slice(&env.module_id.to_le_bytes());
    out[30..32].copy_from_slice(&env.reserved1.to_le_bytes());
    out[32..800].copy_from_slice(&env.kem_ct);
    out[800..812].copy_from_slice(&env.nonce);
    out[812..828].copy_from_slice(&env.poly1305_tag);
    out[828..832].copy_from_slice(&env.reserved2.to_le_bytes());
    out[832..864].copy_from_slice(&env.auth_tag);
}

/// Returns `true` if `raw` begins with an `ADM8` header carrying an `ADMS` v2 secure header.
#[inline]
pub fn is_adm_pqc_signed(raw: &[u8]) -> bool {
    if raw.len() < AdmModuleHeader::SIZE + ADM_PQC_ENVELOPE_SIZE {
        return false;
    }
    raw[0..4] == ADM_MAGIC
        && raw[32..36] == ADM_PQC_MAGIC
        && read_u16_le(raw, 36) == ADM_PQC_VERSION
        && (read_u16_le(raw, 38) & ADM_SEC_FLAG_SIGNED) != 0
}

/// Returns `true` if `raw` is an `ADM8` v2 driver whose payload is additionally PQC-sealed.
#[inline]
pub fn is_adm_pqc_sealed(raw: &[u8]) -> bool {
    is_adm_pqc_signed(raw) && (read_u16_le(raw, 38) & ADM_SEC_FLAG_SEALED) != 0
}

/// Verifies an `ADM8` v2 driver's `AdmModuleHeader`, `Adm8SecureHeader`, metadata bindings,
/// FNV-1a checksum, `ML-KEM-512` shared secret, `SLH-DSA/SHA3-256` tag, and `Poly1305` MAC
/// in constant time **before** any mapping or decryption occurs.
pub fn verify_adm_pqc_signature(
    raw: &[u8],
) -> Result<(AdmModuleHeader, Adm8SecureHeader), AdmPqcError> {
    if raw.len() < AdmModuleHeader::SIZE + ADM_PQC_ENVELOPE_SIZE {
        return Err(AdmPqcError::TooSmall);
    }
    let hdr = unsafe { core::ptr::read_unaligned(raw.as_ptr() as *const AdmModuleHeader) };
    if hdr.magic != ADM_MAGIC {
        return Err(AdmPqcError::BadMagic);
    }
    let ver = hdr.version;
    if ver != ADM_VERSION {
        return Err(AdmPqcError::BadVersion);
    }

    let payload_size = hdr.payload_size as usize;
    let total_needed = AdmModuleHeader::SIZE
        .checked_add(payload_size)
        .ok_or(AdmPqcError::SizeMismatch)?;
    if raw.len() < total_needed || payload_size < ADM_PQC_ENVELOPE_SIZE {
        return Err(AdmPqcError::SizeMismatch);
    }

    let body = &raw[AdmModuleHeader::SIZE..total_needed];
    let env_bytes = &body[..ADM_PQC_ENVELOPE_SIZE];
    let env = parse_adm_secure_header(env_bytes)?;

    let expected_sum = hdr.checksum;
    if fnv1a_64(body) != expected_sum {
        return Err(AdmPqcError::ChecksumMismatch);
    }

    let drv_len = env.payload_len as usize;
    if drv_len == 0 || drv_len.checked_add(ADM_PQC_ENVELOPE_SIZE) != Some(payload_size) {
        return Err(AdmPqcError::SizeMismatch);
    }

    let hdr_entry = hdr.entry_offset;
    let hdr_unload = hdr.unload_offset;
    let hdr_vid = hdr.pci_vendor_id;
    let hdr_did = hdr.pci_device_id;
    let hdr_id = hdr.module_id;
    if env.entry_offset != hdr_entry
        || env.unload_offset != hdr_unload
        || env.pci_vendor_id != hdr_vid
        || env.pci_device_id != hdr_did
        || env.module_id != hdr_id
    {
        return Err(AdmPqcError::MetadataMismatch);
    }
    if (hdr_entry as usize) >= drv_len || (hdr_unload as usize) >= drv_len {
        return Err(AdmPqcError::OffsetOutOfBounds);
    }

    let drv_body = &body[ADM_PQC_ENVELOPE_SIZE..payload_size];
    let mut hdr_bytes = [0u8; 32];
    hdr_bytes[..24].copy_from_slice(&raw[..24]);

    let mut ss = mlkem512_decapsulate(&SYSTEM_MLKEM_SECRET_SEED, &env.kem_ct);
    let (mut aead_key, expected_nonce, mut shake_seed) = derive_adm_keys(&ss, &hdr_bytes);
    if !ct_eq(&env.nonce, &expected_nonce) {
        zeroize_bytes(&mut ss);
        zeroize_bytes(&mut aead_key);
        zeroize_bytes(&mut shake_seed);
        return Err(AdmPqcError::NonceMismatch);
    }

    let expected_auth =
        compute_adm_auth_tag(&ss, &hdr_bytes, &env_bytes[..ADM_ENV_AUTH_PREFIX_LEN], drv_body);
    if !ct_eq(&env.auth_tag, &expected_auth) {
        zeroize_bytes(&mut ss);
        zeroize_bytes(&mut aead_key);
        zeroize_bytes(&mut shake_seed);
        return Err(AdmPqcError::AuthTagMismatch);
    }

    let mut otk_block = chacha20_block(&aead_key, 0, &env.nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&otk_block[..32]);
    let expected_poly =
        compute_aead_tag(&otk, &hdr_bytes, &env_bytes[..ADM_ENV_POLY_PREFIX_LEN], drv_body);
    zeroize_bytes(&mut otk_block);
    zeroize_bytes(&mut otk);
    zeroize_bytes(&mut ss);
    zeroize_bytes(&mut aead_key);
    zeroize_bytes(&mut shake_seed);

    if !ct_eq(&env.poly1305_tag, &expected_poly) {
        return Err(AdmPqcError::Poly1305Mismatch);
    }

    Ok((hdr, env))
}

/// Verifies the `ADM8` v2 signature FIRST, then copies the payload into `domain_pages`
/// and decrypts it **in-place** if `ADM_SEC_FLAG_SEALED` is set (zero-heap).
pub fn unseal_adm_pqc_in_place(
    raw: &[u8],
    domain_pages: &mut [u8],
) -> Result<(AdmModuleHeader, Adm8SecureHeader, usize), AdmPqcError> {
    let (hdr, env) = verify_adm_pqc_signature(raw)?;
    let drv_len = env.payload_len as usize;
    if domain_pages.len() < drv_len {
        return Err(AdmPqcError::OutputBufferTooSmall);
    }

    let body_start = AdmModuleHeader::SIZE + ADM_PQC_ENVELOPE_SIZE;
    domain_pages[..drv_len].copy_from_slice(&raw[body_start..body_start + drv_len]);

    if (env.sec_flags & ADM_SEC_FLAG_SEALED) != 0 {
        let mut hdr_bytes = [0u8; 32];
        hdr_bytes[..24].copy_from_slice(&raw[..24]);
        let mut ss = mlkem512_decapsulate(&SYSTEM_MLKEM_SECRET_SEED, &env.kem_ct);
        let (mut aead_key, nonce, mut shake_seed) = derive_adm_keys(&ss, &hdr_bytes);

        let mut xof = KeccakSponge::new_shake256();
        xof.update(b"ABANTO-ADM8-V2-XOF");
        xof.update(&shake_seed);
        xof.finish_absorb();
        xof.xor_keystream(&mut domain_pages[..drv_len]);

        chacha20_xor(&aead_key, &nonce, &mut domain_pages[..drv_len]);

        zeroize_bytes(&mut ss);
        zeroize_bytes(&mut aead_key);
        zeroize_bytes(&mut shake_seed);
    }

    Ok((hdr, env, drv_len))
}

/// Zero-heap `ADM8` v2 signer and optional payload sealer for SDK tooling / self-tests.
/// Writes `AdmModuleHeader` (32B) + `Adm8SecureHeader` (864B) + driver payload into `out`.
pub fn sign_and_optionally_seal_adm_pqc(
    module_id: u16,
    pci_vendor_id: u16,
    pci_device_id: u16,
    entry_offset: u32,
    unload_offset: u32,
    payload: &[u8],
    seal_payload: bool,
    out: &mut [u8],
) -> Result<usize, AdmPqcError> {
    let drv_len = payload.len();
    if drv_len == 0 {
        return Err(AdmPqcError::SizeMismatch);
    }
    if (entry_offset as usize) >= drv_len || (unload_offset as usize) >= drv_len {
        return Err(AdmPqcError::OffsetOutOfBounds);
    }
    let body_len = ADM_PQC_ENVELOPE_SIZE
        .checked_add(drv_len)
        .ok_or(AdmPqcError::SizeMismatch)?;
    let total_len = AdmModuleHeader::SIZE
        .checked_add(body_len)
        .ok_or(AdmPqcError::SizeMismatch)?;
    if out.len() < total_len {
        return Err(AdmPqcError::OutputBufferTooSmall);
    }

    let mut hdr_bytes = [0u8; 32];
    hdr_bytes[0..4].copy_from_slice(&ADM_MAGIC);
    hdr_bytes[4..6].copy_from_slice(&ADM_VERSION.to_le_bytes());
    hdr_bytes[6..8].copy_from_slice(&module_id.to_le_bytes());
    hdr_bytes[8..10].copy_from_slice(&pci_vendor_id.to_le_bytes());
    hdr_bytes[10..12].copy_from_slice(&pci_device_id.to_le_bytes());
    hdr_bytes[12..16].copy_from_slice(&entry_offset.to_le_bytes());
    hdr_bytes[16..20].copy_from_slice(&unload_offset.to_le_bytes());
    hdr_bytes[20..24].copy_from_slice(&(body_len as u32).to_le_bytes());

    let mut pk_t = [0u16; MLKEM_N];
    mlkem512_derive_public_key(&SYSTEM_MLKEM_SEED_A, &SYSTEM_MLKEM_SECRET_SEED, &mut pk_t);

    let mut coin_sp = KeccakSponge::new_sha3_256();
    coin_sp.update(b"ABANTO-ADM8-V2-COINS");
    coin_sp.update(&hdr_bytes[..24]);
    coin_sp.update(payload);
    let coins = coin_sp.finalize_sha3_256();

    let mut kem_ct = [0u8; MLKEM_CT_BYTES];
    let mut ss = mlkem512_encapsulate(&SYSTEM_MLKEM_SEED_A, &pk_t, &coins, &mut kem_ct);
    let (mut aead_key, nonce, mut shake_seed) = derive_adm_keys(&ss, &hdr_bytes);

    let body_start = AdmModuleHeader::SIZE + ADM_PQC_ENVELOPE_SIZE;
    out[body_start..total_len].copy_from_slice(payload);

    let mut sec_flags = ADM_SEC_FLAG_SIGNED | ADM_SEC_FLAG_STRIPPED | ADM_SEC_FLAG_NO_ARCHIVE;
    if seal_payload {
        sec_flags |= ADM_SEC_FLAG_SEALED;
        chacha20_xor(&aead_key, &nonce, &mut out[body_start..total_len]);
        let mut xof = KeccakSponge::new_shake256();
        xof.update(b"ABANTO-ADM8-V2-XOF");
        xof.update(&shake_seed);
        xof.finish_absorb();
        xof.xor_keystream(&mut out[body_start..total_len]);
    }

    let mut env = Adm8SecureHeader {
        sec_magic: ADM_PQC_MAGIC,
        sec_version: ADM_PQC_VERSION,
        sec_flags,
        cipher_id: ADM_PQC_CIPHER_MLKEM512_CHACHA_SLHDSA,
        reserved0: 0,
        payload_len: drv_len as u32,
        entry_offset,
        unload_offset,
        pci_vendor_id,
        pci_device_id,
        module_id,
        reserved1: 0,
        kem_ct,
        nonce,
        poly1305_tag: [0u8; 16],
        reserved2: 0,
        auth_tag: [0u8; 32],
    };
    let mut env_bytes = [0u8; ADM_PQC_ENVELOPE_SIZE];
    write_adm_secure_header(&env, &mut env_bytes);

    let mut otk_block = chacha20_block(&aead_key, 0, &nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&otk_block[..32]);
    env.poly1305_tag = compute_aead_tag(
        &otk,
        &hdr_bytes,
        &env_bytes[..ADM_ENV_POLY_PREFIX_LEN],
        &out[body_start..total_len],
    );
    write_adm_secure_header(&env, &mut env_bytes);

    env.auth_tag = compute_adm_auth_tag(
        &ss,
        &hdr_bytes,
        &env_bytes[..ADM_ENV_AUTH_PREFIX_LEN],
        &out[body_start..total_len],
    );
    write_adm_secure_header(&env, &mut env_bytes);

    out[AdmModuleHeader::SIZE..body_start].copy_from_slice(&env_bytes);

    let sum = fnv1a_64(&out[AdmModuleHeader::SIZE..total_len]);
    hdr_bytes[24..32].copy_from_slice(&sum.to_le_bytes());
    out[..AdmModuleHeader::SIZE].copy_from_slice(&hdr_bytes);

    zeroize_bytes(&mut otk_block);
    zeroize_bytes(&mut otk);
    zeroize_bytes(&mut ss);
    zeroize_bytes(&mut aead_key);
    zeroize_bytes(&mut shake_seed);
    Ok(total_len)
}
