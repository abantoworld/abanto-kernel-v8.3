//! Zero-Copy Capability Grant Table ABI (`abanto-abi::grant`)
//!
//! Enables `.aep` user applications and `.adm` Ring-3 drivers to share physical
//! memory frames directly across isolated CR3 address spaces without bounce-buffer
//! copies. Every grant mapping is tagged `FLAG_BORROWED` so peer teardown never
//! double-frees the owner's physical frames, and carries CHERI-style monotonic
//! permission attenuation (`req_perms ⊆ grant.perms`).

/// Magic tag `"GRT8"` for grant request descriptors.
pub const GRANT_MAGIC: u32 = 0x4752_5438;

/// Maximum concurrent active zero-copy grants in the kernel static table.
pub const GRANT_MAX_ENTRIES: usize = 256;

/// Maximum 4 KiB pages stored in a single non-huge grant slot (256 KiB span).
pub const GRANT_MAX_PAGES_4K: usize = 64;

/// Maximum byte span for a single 4 KiB-backed grant (256 KiB).
pub const GRANT_MAX_BYTES_4K: usize = GRANT_MAX_PAGES_4K * crate::PAGE_SIZE_4K;

/// 2 MiB huge page size in bytes.
pub const HUGE_PAGE_2M_BYTES: usize = 2 * 1024 * 1024;

/// Permission bitmask for zero-copy granted regions.
pub const GRANT_PERM_READ: u32 = 1 << 0;
pub const GRANT_PERM_WRITE: u32 = 1 << 1;
pub const GRANT_PERM_RW: u32 = GRANT_PERM_READ | GRANT_PERM_WRITE;

/// Grant creation/mapping flags.
pub const GRANT_FLAG_NONE: u32 = 0;
pub const GRANT_FLAG_NO_CACHE: u32 = 1 << 0;
pub const GRANT_FLAG_2M_HUGE: u32 = 1 << 1;
pub const GRANT_FLAG_BORROWED: u32 = 1 << 2;

/// Sentinel `peer_domain` authorizing any active Ring-3 `.adm` sandbox peer to map.
pub const GRANT_PEER_ANY_ADM: u64 = 0;

/// Canonical syscall numbers matching `SovereignCall::Grant*`.
pub const SYS_GRANT_CREATE: u64 = 27;
pub const SYS_GRANT_MAP: u64 = 28;
pub const SYS_GRANT_REVOKE: u64 = 29;

/// Request structure passed to `SYS_GRANT_CREATE`.
#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct GrantCreateRequest {
    pub magic: u32,
    pub perms: u32,
    pub flags: u32,
    pub _pad: u32,
    pub owner_va: u64,
    pub byte_len: u64,
    pub peer_domain: u64,
    pub out_grant_id: u64,
}

impl GrantCreateRequest {
    pub const EMPTY: Self = Self {
        magic: GRANT_MAGIC,
        perms: GRANT_PERM_READ,
        flags: GRANT_FLAG_NONE,
        _pad: 0,
        owner_va: 0,
        byte_len: 0,
        peer_domain: GRANT_PEER_ANY_ADM,
        out_grant_id: 0,
    };

    #[inline(always)]
    pub const fn new(
        owner_va: u64,
        byte_len: u64,
        peer_domain: u64,
        perms: u32,
        flags: u32,
    ) -> Self {
        Self {
            magic: GRANT_MAGIC,
            perms,
            flags,
            _pad: 0,
            owner_va,
            byte_len,
            peer_domain,
            out_grant_id: 0,
        }
    }
}

/// Public metadata descriptor for an active zero-copy grant entry (C-ABI safe).
#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct ZeroCopyGrantDesc {
    pub grant_id: u64,
    pub owner_domain: u64,
    pub peer_domain: u64,
    pub owner_va: u64,
    pub peer_va: u64,
    pub byte_len: u64,
    pub perms: u32,
    pub flags: u32,
}

impl ZeroCopyGrantDesc {
    pub const EMPTY: Self = Self {
        grant_id: 0,
        owner_domain: 0,
        peer_domain: 0,
        owner_va: 0,
        peer_va: 0,
        byte_len: 0,
        perms: 0,
        flags: 0,
    };
}
