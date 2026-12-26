//! In-Memory Zero-Heap `AEP8` v2 Verifier & PQC Decryptor (`crates/abanto-os/src/aep_loader.rs`)
//!
//! Enforces strict non-extractable `.aep` execution inside `abanto-os.aos`:
//! - When `AEP8_FLAG_PQC_ENCRYPTED` is set in the 32-byte `AepAppHeader`, verifies the
//!   `SLH-DSA` / `SHA3-256` authentication tag and `Poly1305` AEAD tag FIRST, then
//!   decrypts the flat payload **in-place** inside isolated Ring-3 domain pages
//!   (`AEP_DOMAIN_PAGES`, static `.bss`, zero-heap).
//! - Decrypted bytes are NEVER written back to VFS or disk, and are volatile-zeroized
//!   immediately after execution handoff via `wipe_domain_pages()`.
//! - Legacy unencrypted `AEP8` v1 packages remain supported via FNV-1a verification.

use crate::afs_v30::MAX_VFS_IO_BYTES;
use abanto_abi::module_format::fnv1a_64;
use abanto_abi::module_lifecycle::{AepAppHeader, AEP_MAGIC, AEP_VERSION};
use abanto_sdk::pqc_aep::{
    decrypt_aep_pqc_in_place, is_aep_pqc_encrypted, verify_aep_pqc_seal, zeroize_bytes,
    AepPqcError, AEP8_FLAG_PQC_ENCRYPTED,
};

/// Isolated zero-heap static `.bss` staging pages simulating the Ring-3 domain map
/// where PQC-encrypted `.aep` payloads are decrypted strictly in-memory.
static mut AEP_DOMAIN_PAGES: [u8; MAX_VFS_IO_BYTES] = [0; MAX_VFS_IO_BYTES];

/// Isolated zero-heap static `.bss` buffer holding a kernel-compatible flat `AEP8` v1 image
/// (32-byte `AepAppHeader` + decrypted flat code with `PQC8` stripped) for `sys_module_install` /
/// `sys_module_update` / `sys_package_run`.
static mut AEP_EXEC_IMAGE: [u8; 32 + MAX_VFS_IO_BYTES] = [0; 32 + MAX_VFS_IO_BYTES];

/// Metadata produced by successful `.aep` validation / in-place decryption.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct LoadedAepInfo {
    pub app_id: u16,
    pub app_rev: u16,
    pub window_flags: u16,
    pub entry_offset: u32,
    pub exit_offset: u32,
    pub plaintext_len: usize,
    pub pqc_encrypted: bool,
}

/// Errors emitted when rejecting malformed or tampered `.aep` binaries.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum AepLoadError {
    InvalidHeader,
    TamperDetected(AepPqcError),
    DomainBufferTooSmall,
}

impl AepLoadError {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidHeader => "Invalid AEP8 header or FNV-1a checksum mismatch",
            Self::TamperDetected(AepPqcError::AuthTagMismatch) => {
                "SLH-DSA/SHA3-256 auth tag mismatch (tampered .aep rejected)"
            }
            Self::TamperDetected(AepPqcError::Poly1305Mismatch) => {
                "Poly1305 AEAD tag mismatch (tampered .aep rejected)"
            }
            Self::TamperDetected(AepPqcError::ChecksumMismatch) => {
                "AEP8 FNV-1a checksum mismatch (tampered .aep rejected)"
            }
            Self::TamperDetected(AepPqcError::NonceMismatch) => {
                "PQC nonce binding mismatch (tampered .aep rejected)"
            }
            Self::TamperDetected(_) => "PQC AEP8 envelope validation failed",
            Self::DomainBufferTooSmall => "AEP8 payload exceeds isolated Ring-3 domain pages",
        }
    }
}

/// Validates an `.aep` package buffer without decrypting to disk/VFS.
/// Used during `apm install` and `apm update` so only authentic, still-encrypted
/// `.aep` binaries are accepted into `abanto://apps/`.
pub fn validate_aep_package(raw: &[u8]) -> Result<LoadedAepInfo, AepLoadError> {
    if is_aep_pqc_encrypted(raw) {
        let (hdr, env) = verify_aep_pqc_seal(raw).map_err(AepLoadError::TamperDetected)?;
        Ok(LoadedAepInfo {
            app_id: hdr.app_id,
            app_rev: hdr.app_rev,
            window_flags: hdr.window_flags,
            entry_offset: hdr.entry_offset,
            exit_offset: hdr.exit_offset,
            plaintext_len: env.plaintext_len as usize,
            pqc_encrypted: true,
        })
    } else {
        let (hdr, payload) =
            AepAppHeader::parse(raw).map_err(|_| AepLoadError::InvalidHeader)?;
        Ok(LoadedAepInfo {
            app_id: hdr.app_id,
            app_rev: hdr.app_rev,
            window_flags: hdr.window_flags,
            entry_offset: hdr.entry_offset,
            exit_offset: hdr.exit_offset,
            plaintext_len: payload.len(),
            pqc_encrypted: false,
        })
    }
}

/// Verifies integrity FIRST and then decrypts PQC-sealed `AEP8` v2 payloads **in-place**
/// inside the caller-provided isolated Ring-3 domain pages slice (zero-heap).
/// Refuses execution immediately if even 1 byte of the `.aep` binary has been tampered with.
pub fn load_and_decrypt_aep_into_domain(
    raw: &[u8],
    domain_pages: &mut [u8],
) -> Result<LoadedAepInfo, AepLoadError> {
    if is_aep_pqc_encrypted(raw) {
        let (hdr, pt_len) =
            decrypt_aep_pqc_in_place(raw, domain_pages).map_err(|e| {
                // Ensure zero residual bytes remain on failure.
                zeroize_bytes(domain_pages);
                AepLoadError::TamperDetected(e)
            })?;
        Ok(LoadedAepInfo {
            app_id: hdr.app_id,
            app_rev: hdr.app_rev,
            window_flags: hdr.window_flags,
            entry_offset: hdr.entry_offset,
            exit_offset: hdr.exit_offset,
            plaintext_len: pt_len,
            pqc_encrypted: true,
        })
    } else {
        let (hdr, payload) =
            AepAppHeader::parse(raw).map_err(|_| AepLoadError::InvalidHeader)?;
        if domain_pages.len() < payload.len() {
            return Err(AepLoadError::DomainBufferTooSmall);
        }
        domain_pages[..payload.len()].copy_from_slice(payload);
        Ok(LoadedAepInfo {
            app_id: hdr.app_id,
            app_rev: hdr.app_rev,
            window_flags: hdr.window_flags,
            entry_offset: hdr.entry_offset,
            exit_offset: hdr.exit_offset,
            plaintext_len: payload.len(),
            pqc_encrypted: false,
        })
    }
}

/// Convenience wrapper decrypting directly into `abanto-os.aos`'s isolated static
/// `AEP_DOMAIN_PAGES` `.bss` buffer (never touching heap or VFS).
pub fn verify_and_decrypt_staged(raw: &[u8]) -> Result<LoadedAepInfo, AepLoadError> {
    let domain_pages = unsafe { &mut *core::ptr::addr_of_mut!(AEP_DOMAIN_PAGES) };
    load_and_decrypt_aep_into_domain(raw, domain_pages)
}

/// Packs the already-verified, decrypted flat payload from `AEP_DOMAIN_PAGES` with a clean
/// 32-byte `AepAppHeader` (`AEP8_FLAG_PQC_ENCRYPTED` cleared, `PQC8` envelope stripped) so the
/// unmodified Ring-0 kernel maps executable `app_main` code directly at `AEP_APP_BASE_VA`.
pub fn build_kernel_aep_image(info: &LoadedAepInfo) -> Option<&'static [u8]> {
    let pt_len = info.plaintext_len;
    if pt_len == 0 || pt_len > MAX_VFS_IO_BYTES {
        return None;
    }
    let domain_pages = unsafe { &*core::ptr::addr_of!(AEP_DOMAIN_PAGES) };
    let out = unsafe { &mut *core::ptr::addr_of_mut!(AEP_EXEC_IMAGE) };
    let payload = &domain_pages[..pt_len];
    let checksum = fnv1a_64(payload);
    let clean_flags = info.window_flags & !AEP8_FLAG_PQC_ENCRYPTED;

    out[0..4].copy_from_slice(&AEP_MAGIC);
    out[4..6].copy_from_slice(&AEP_VERSION.to_le_bytes());
    out[6..8].copy_from_slice(&info.app_id.to_le_bytes());
    out[8..10].copy_from_slice(&info.app_rev.to_le_bytes());
    out[10..12].copy_from_slice(&clean_flags.to_le_bytes());
    out[12..16].copy_from_slice(&info.entry_offset.to_le_bytes());
    out[16..20].copy_from_slice(&info.exit_offset.to_le_bytes());
    out[20..24].copy_from_slice(&(pt_len as u32).to_le_bytes());
    out[24..32].copy_from_slice(&checksum.to_le_bytes());
    out[32..32 + pt_len].copy_from_slice(payload);
    Some(&out[..32 + pt_len])
}

/// Volatile-zeroizes the isolated Ring-3 staging pages and flat exec image after handoff.
pub fn wipe_domain_pages(byte_count: usize) {
    let domain_pages = unsafe { &mut *core::ptr::addr_of_mut!(AEP_DOMAIN_PAGES) };
    let n = byte_count.min(domain_pages.len());
    zeroize_bytes(&mut domain_pages[..n]);
    let exec_img = unsafe { &mut *core::ptr::addr_of_mut!(AEP_EXEC_IMAGE) };
    let m = byte_count.saturating_add(32).min(exec_img.len());
    zeroize_bytes(&mut exec_img[..m]);
}
