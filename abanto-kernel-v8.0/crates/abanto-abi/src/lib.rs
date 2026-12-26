//! ABANTO-KERNEL v8.1 Sovereign Shared ABI Contract (`abanto-abi`)
//!
//! 100% `#![no_std]`, strictly zero-heap, zero foreign OS conventions.

#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]

pub mod asutra_ring;
pub mod boot_handoff;
pub mod capability;
pub mod doorbell;
pub mod fabric_channel;
pub mod gdi;
pub mod grant;
pub mod handoff;
pub mod input_ring;
pub mod module_format;
pub mod module_lifecycle;
pub mod net_ring;
pub mod nvme_conduit;
pub mod sovereign_call;

/// Magic identifier: "ABNT81\0\0" in little-endian u64.
pub const ABANTO_ABI_MAGIC: u64 = 0x0000_3138_544E_4241;

/// Major ABI contract version. Kernel and isolated domains validate this on handshake.
pub const ABANTO_ABI_MAJOR: u16 = 8;
pub const ABANTO_ABI_MINOR: u16 = 1;

pub const PAGE_SIZE_4K: usize = 4096;
pub const CACHE_LINE_SIZE: usize = 64;
