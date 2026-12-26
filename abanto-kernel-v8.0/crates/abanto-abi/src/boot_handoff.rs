//! ABANTO-BOOT v1 Sovereign Bootloader Handoff Contract (`abanto-abi::boot_handoff`)
//!
//! Passed directly from Stage-2 firmware loaders (UEFI or Legacy BIOS) to `abanto-kernel.akb`
//! via register `RDI`. 100% `#![no_std]`, zero-heap, and free of external boot protocols.

/// Little-endian signature `"OBANTOV1"` (`0x4F42_414E_544F_5631`).
pub const ABANTO_BOOT_MAGIC: u64 = 0x4F42_414E_544F_5631;
pub const ABANTO_BOOT_VERSION: u32 = 0x0001_0000;

pub const MAX_BOOT_MEMORY_SPANS: usize = 64;
pub const MAX_BOOT_CAPSULES: usize = 24;
pub const MAX_BOOT_CORES: usize = 64;
pub const CAPSULE_NAME_BYTES: usize = 32;

/// Execution topology chosen at boot time by firmware or boot manifest.
#[repr(u32)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum BootTopologyMode {
    /// Multi-domain pure-hybrid micro-nucleus with isolated Ring-3 `.adm`/`.aep` sandboxes.
    PureHybridMultiDomain = 1,
    /// Single-address-space Unikernel (`UNK`) direct-boot execution mode.
    UnikernelDirectSingle = 2,
}

/// Sovereign classification of physical address ranges.
#[repr(u32)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum SpanKind {
    Reserved = 0,
    UsableDram = 1,
    NucleusImage = 2,
    FirmwareTables = 3,
    ScanoutMmio = 4,
    CxlPooledMemory = 5,
    PersistentNvm = 6,
    ReclaimableBoot = 7,
}

/// Physical memory span descriptor reported by ABANTO-BOOT v1.
#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct PhysMemorySpan {
    pub base_phys: u64,
    pub byte_len: u64,
    pub kind: SpanKind,
    pub numa_domain: u16,
    pub flags: u16,
}

impl PhysMemorySpan {
    pub const EMPTY: Self = Self {
        base_phys: 0,
        byte_len: 0,
        kind: SpanKind::Reserved,
        numa_domain: 0,
        flags: 0,
    };

    #[inline]
    pub const fn end_phys(&self) -> u64 {
        self.base_phys.saturating_add(self.byte_len)
    }

    #[inline]
    pub const fn is_usable(&self) -> bool {
        matches!(self.kind, SpanKind::UsableDram)
    }

    #[inline]
    pub const fn is_cxl_pool(&self) -> bool {
        matches!(self.kind, SpanKind::CxlPooledMemory)
    }
}

/// Role classification for pre-loaded sovereign boot capsules (`.aos`, `.aui`, `.adm`, `.aep`, `.unk`).
#[repr(u32)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum CapsuleRole {
    Unspecified = 0,
    DomainSupervisor = 1,
    SpatialCompositor = 2,
    HardwareModule = 3,
    UserSandboxApp = 4,
    UnikernelPayload = 5,
}

/// Pre-loaded binary capsule staged in physical RAM by ABANTO-BOOT v1.
#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct BootCapsule {
    pub phys_addr: u64,
    pub byte_len: u64,
    pub fnv64_digest: u64,
    pub role: CapsuleRole,
    pub name_len: u8,
    pub flags: u8,
    pub reserved: u16,
    pub name: [u8; CAPSULE_NAME_BYTES],
}

impl BootCapsule {
    pub const EMPTY: Self = Self {
        phys_addr: 0,
        byte_len: 0,
        fnv64_digest: 0,
        role: CapsuleRole::Unspecified,
        name_len: 0,
        flags: 0,
        reserved: 0,
        name: [0u8; CAPSULE_NAME_BYTES],
    };

    #[inline]
    pub fn name_bytes(&self) -> &[u8] {
        let len = (self.name_len as usize).min(CAPSULE_NAME_BYTES);
        &self.name[..len]
    }
}

/// Linear scanout framebuffer surface passed directly from firmware GOP / VBE.
#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct ScanoutSurface {
    pub phys_base: u64,
    pub virt_base: u64,
    pub width: u32,
    pub height: u32,
    pub pitch_bytes: u32,
    pub bits_per_pixel: u16,
    pub format_tag: u16, // 0 = RGBX8888, 1 = BGRX8888
}

impl ScanoutSurface {
    pub const EMPTY: Self = Self {
        phys_base: 0,
        virt_base: 0,
        width: 0,
        height: 0,
        pitch_bytes: 0,
        bits_per_pixel: 0,
        format_tag: 0,
    };

    #[inline]
    pub const fn is_present(&self) -> bool {
        (self.phys_base != 0 || self.virt_base != 0) && self.width > 0 && self.height > 0
    }
}

/// Hardware AP core slot advertised by ABANTO-BOOT v1 (zero-heap fixed array).
#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct BootCoreSlot {
    pub lapic_id: u32,
    pub acpi_uid: u32,
    pub flags: u32, // bit 0 = present, bit 1 = bsp
    pub reserved: u32,
}

impl BootCoreSlot {
    pub const EMPTY: Self = Self {
        lapic_id: 0,
        acpi_uid: 0,
        flags: 0,
        reserved: 0,
    };

    #[inline]
    pub const fn is_present(&self) -> bool {
        (self.flags & 1) != 0
    }

    #[inline]
    pub const fn is_bsp(&self) -> bool {
        (self.flags & 2) != 0
    }
}

/// Complete fixed-size `ABANTO-BOOT v1` handoff block passed in `RDI` at `_start`.
#[repr(C, align(64))]
#[derive(Copy, Clone)]
pub struct AbantoBootHandoff {
    pub magic: u64,
    pub version: u32,
    pub topology: BootTopologyMode,
    pub hhdm_offset: u64,
    pub acpi_rsdp_phys: u64,
    pub bsp_lapic_id: u32,
    pub core_count: u32,
    pub span_count: u32,
    pub capsule_count: u32,
    pub scanout: ScanoutSurface,
    pub unikernel_entry_phys: u64,
    pub unikernel_arena_bytes: u64,
    pub spans: [PhysMemorySpan; MAX_BOOT_MEMORY_SPANS],
    pub capsules: [BootCapsule; MAX_BOOT_CAPSULES],
    pub cores: [BootCoreSlot; MAX_BOOT_CORES],
}

impl AbantoBootHandoff {
    pub const EMPTY: Self = Self {
        magic: ABANTO_BOOT_MAGIC,
        version: ABANTO_BOOT_VERSION,
        topology: BootTopologyMode::PureHybridMultiDomain,
        hhdm_offset: 0xFFFF_8000_0000_0000,
        acpi_rsdp_phys: 0,
        bsp_lapic_id: 0,
        core_count: 1,
        span_count: 0,
        capsule_count: 0,
        scanout: ScanoutSurface::EMPTY,
        unikernel_entry_phys: 0,
        unikernel_arena_bytes: 0,
        spans: [PhysMemorySpan::EMPTY; MAX_BOOT_MEMORY_SPANS],
        capsules: [BootCapsule::EMPTY; MAX_BOOT_CAPSULES],
        cores: [BootCoreSlot::EMPTY; MAX_BOOT_CORES],
    };

    #[inline]
    pub const fn is_valid(&self) -> bool {
        self.magic == ABANTO_BOOT_MAGIC && self.version == ABANTO_BOOT_VERSION
    }

    #[inline]
    pub fn memory_spans(&self) -> &[PhysMemorySpan] {
        let n = (self.span_count as usize).min(MAX_BOOT_MEMORY_SPANS);
        &self.spans[..n]
    }

    #[inline]
    pub fn boot_capsules(&self) -> &[BootCapsule] {
        let n = (self.capsule_count as usize).min(MAX_BOOT_CAPSULES);
        &self.capsules[..n]
    }

    #[inline]
    pub fn boot_cores(&self) -> &[BootCoreSlot] {
        let n = (self.core_count as usize).min(MAX_BOOT_CORES);
        &self.cores[..n]
    }
}
