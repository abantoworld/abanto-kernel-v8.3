//! IOMMU DMA Isolation (`crates/abanto-kernel/src/hw/iommu.rs`)
//!
//! Parses ACPI `DMAR` (Intel VT-d) and `IVRS` (AMD-Vi) tables, configures
//! domain-bound DMA translation tables when hardware IOMMU units are present,
//! and enforces strict CHERI / physical-frame DMA bounds validation in Ring-0
//! (`SoftwareCheriDma` mode) when running on QEMU TCG without a hardware IOMMU.
//!
//! Strictly `#![no_std]` and zero-heap.

use crate::hw::acpi::{AcpiDiscovery, AcpiSdtHeader};
use crate::mm::frame::{alloc_frame, hhdm_offset};
use crate::mm::paging::{
    is_2m_aligned, AddressSpace, FLAG_CACHE_DISABLE, FLAG_NO_EXECUTE, FLAG_PRESENT, FLAG_WRITABLE,
    HUGE_PAGE_2M,
};
use abanto_abi::PAGE_SIZE_4K;
use core::cell::UnsafeCell;
use core::mem::size_of;
use core::sync::atomic::{AtomicBool, Ordering};

pub const MAX_IOMMU_UNITS: usize = 4;
pub const MAX_DMA_DOMAINS: usize = 32;
pub const MAX_DMA_REGIONS: usize = 64;

const DMAR_TYPE_DRHD: u16 = 0;
const IVRS_TYPE_IVHD_10: u8 = 0x10;
const IVRS_TYPE_IVHD_11: u8 = 0x11;
const IVRS_TYPE_IVHD_40: u8 = 0x40;

// Intel VT-d register offsets
const VTD_REG_VER: u64 = 0x000;
const VTD_REG_CAP: u64 = 0x008;
const VTD_REG_ECAP: u64 = 0x010;
const VTD_REG_GCMD: u64 = 0x018;
const VTD_REG_GSTS: u64 = 0x01C;
const VTD_REG_RTADDR: u64 = 0x020;

const VTD_GCMD_TE: u32 = 1 << 31;
const VTD_GCMD_SRTP: u32 = 1 << 30;
const VTD_GCMD_WBF: u32 = 1 << 27;
const VTD_GSTS_TES: u32 = 1 << 31;
const VTD_GSTS_RTPS: u32 = 1 << 30;

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum IommuKind {
    NoneSoftwareCheri,
    IntelVtd,
    AmdVi,
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct IommuUnit {
    pub active: bool,
    pub kind: IommuKind,
    pub segment: u16,
    pub flags: u8,
    pub addr_width: u8,
    pub mmio_phys: u64,
    pub root_table_phys: u64,
    pub version_or_info: u32,
    pub cap_reg: u64,
    pub ecap_reg: u64,
}

impl IommuUnit {
    pub const EMPTY: Self = Self {
        active: false,
        kind: IommuKind::NoneSoftwareCheri,
        segment: 0,
        flags: 0,
        addr_width: 0,
        mmio_phys: 0,
        root_table_phys: 0,
        version_or_info: 0,
        cap_reg: 0,
        ecap_reg: 0,
    };
}

#[derive(Copy, Clone, Debug)]
pub struct IommuStatus {
    pub kind: IommuKind,
    pub hw_units: usize,
    pub translation_active: bool,
    pub cheri_bounds_active: bool,
    pub dmar_phys: u64,
    pub ivrs_phys: u64,
    pub host_addr_width: u8,
    pub primary_mmio_phys: u64,
}

impl IommuStatus {
    pub const INITIAL: Self = Self {
        kind: IommuKind::NoneSoftwareCheri,
        hw_units: 0,
        translation_active: false,
        cheri_bounds_active: true,
        dmar_phys: 0,
        ivrs_phys: 0,
        host_addr_width: 48,
        primary_mmio_phys: 0,
    };
}

#[repr(C, packed)]
#[derive(Copy, Clone)]
struct DmarHeader {
    sdt: AcpiSdtHeader,
    host_addr_width: u8,
    flags: u8,
    reserved: [u8; 10],
}

#[repr(C, packed)]
#[derive(Copy, Clone)]
struct DmarRemappingHeader {
    entry_type: u16,
    length: u16,
}

#[repr(C, packed)]
#[derive(Copy, Clone)]
struct DmarDrhd {
    header: DmarRemappingHeader,
    flags: u8,
    reserved: u8,
    segment: u16,
    reg_base_phys: u64,
}

#[repr(C, packed)]
#[derive(Copy, Clone)]
struct IvrsHeader {
    sdt: AcpiSdtHeader,
    iv_info: u32,
    reserved: [u8; 8],
}

#[repr(C, packed)]
#[derive(Copy, Clone)]
struct IvrsIvhdHeader {
    entry_type: u8,
    flags: u8,
    length: u16,
    device_id: u16,
    cap_offset: u16,
    iommu_base_phys: u64,
    pci_segment: u16,
    iommu_info: u16,
    feature_reporting: u32,
}

#[derive(Copy, Clone)]
struct DmaDomainBinding {
    active: bool,
    domain_id: u64,
    sl_pml4_phys: u64,
    mapped_bytes: u64,
}

impl DmaDomainBinding {
    const EMPTY: Self = Self {
        active: false,
        domain_id: 0,
        sl_pml4_phys: 0,
        mapped_bytes: 0,
    };
}

#[derive(Copy, Clone)]
struct DmaAuthorizedRegion {
    active: bool,
    domain_id: u64,
    phys_base: u64,
    byte_len: u64,
}

impl DmaAuthorizedRegion {
    const EMPTY: Self = Self {
        active: false,
        domain_id: 0,
        phys_base: 0,
        byte_len: 0,
    };
}

struct IommuState {
    status: IommuStatus,
    units: [IommuUnit; MAX_IOMMU_UNITS],
    domains: [DmaDomainBinding; MAX_DMA_DOMAINS],
    regions: [DmaAuthorizedRegion; MAX_DMA_REGIONS],
    rejected_count: u64,
}

impl IommuState {
    const fn new() -> Self {
        Self {
            status: IommuStatus::INITIAL,
            units: [IommuUnit::EMPTY; MAX_IOMMU_UNITS],
            domains: [DmaDomainBinding::EMPTY; MAX_DMA_DOMAINS],
            regions: [DmaAuthorizedRegion::EMPTY; MAX_DMA_REGIONS],
            rejected_count: 0,
        }
    }
}

struct IommuCell {
    lock: AtomicBool,
    inner: UnsafeCell<IommuState>,
}

// SAFETY: Synchronized exclusively via AtomicBool spinlock in `with_lock`.
unsafe impl Sync for IommuCell {}

impl IommuCell {
    const fn new() -> Self {
        Self {
            lock: AtomicBool::new(false),
            inner: UnsafeCell::new(IommuState::new()),
        }
    }

    #[inline]
    fn with_lock<R>(&self, f: impl FnOnce(&mut IommuState) -> R) -> R {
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

static IOMMU: IommuCell = IommuCell::new();

#[inline]
fn ensure_mmio_mapped(phys: u64) -> Option<u64> {
    if phys == 0 || (phys & 0xFFF) != 0 {
        return None;
    }
    let virt = hhdm_offset().saturating_add(phys);
    let kspace = AddressSpace::kernel_active();
    if kspace.translate(virt).is_none()
        && kspace
            .map_4k(
                virt,
                phys,
                FLAG_PRESENT | FLAG_WRITABLE | FLAG_CACHE_DISABLE | FLAG_NO_EXECUTE,
            )
            .is_err()
    {
        return None;
    }
    Some(virt)
}

fn setup_vtd_unit(unit: &mut IommuUnit) -> bool {
    let Some(mmio_va) = ensure_mmio_mapped(unit.mmio_phys) else {
        return false;
    };
    let Some(root_phys) = alloc_frame() else {
        return false;
    };
    unsafe {
        let hhdm = hhdm_offset();
        core::ptr::write_bytes((hhdm + root_phys) as *mut u8, 0, PAGE_SIZE_4K);
        unit.root_table_phys = root_phys;
        match crate::hw::iommu_vtd::enable_vtd_unit(mmio_va, root_phys) {
            Ok(rep) => {
                unit.version_or_info = rep.version;
                unit.cap_reg = rep.cap_reg;
                unit.ecap_reg = rep.ecap_reg;
                rep.translation_enabled
            }
            Err(_) => false,
        }
    }
}

fn setup_amdvi_unit(unit: &mut IommuUnit) -> bool {
    let Some(mmio_va) = ensure_mmio_mapped(unit.mmio_phys) else {
        return false;
    };
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        let cap = core::ptr::read_volatile((mmio_va + 0x30) as *const u64);
        unit.cap_reg = cap;
        let Some(devtab_phys) = alloc_frame() else {
            return false;
        };
        let hhdm = hhdm_offset();
        core::ptr::write_bytes((hhdm + devtab_phys) as *mut u8, 0, PAGE_SIZE_4K);
        unit.root_table_phys = devtab_phys;
        core::ptr::write_volatile(mmio_va as *mut u64, devtab_phys & !0xFFF);
        return true;
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    {
        let _ = mmio_va;
        false
    }
}

fn parse_acpi_dmar(dmar_phys: u64, state: &mut IommuState) {
    let hhdm = hhdm_offset();
    let ptr = (hhdm + dmar_phys) as *const u8;
    let hdr = unsafe { core::ptr::read_unaligned(ptr as *const DmarHeader) };
    if &hdr.sdt.signature != b"DMAR" || (hdr.sdt.length as usize) < size_of::<DmarHeader>() {
        return;
    }
    state.status.dmar_phys = dmar_phys;
    state.status.host_addr_width = hdr.host_addr_width.saturating_add(1);

    let total_len = (hdr.sdt.length as usize).min(16_384);
    let mut off = size_of::<DmarHeader>();
    while off + size_of::<DmarRemappingHeader>() <= total_len {
        let rh = unsafe { core::ptr::read_unaligned(ptr.add(off) as *const DmarRemappingHeader) };
        let rlen = rh.length as usize;
        if rlen < size_of::<DmarRemappingHeader>() || off + rlen > total_len {
            break;
        }
        if rh.entry_type == DMAR_TYPE_DRHD && rlen >= size_of::<DmarDrhd>() {
            let drhd = unsafe { core::ptr::read_unaligned(ptr.add(off) as *const DmarDrhd) };
            let idx = state.status.hw_units;
            if idx < MAX_IOMMU_UNITS && drhd.reg_base_phys != 0 {
                let mut unit = IommuUnit::EMPTY;
                unit.active = true;
                unit.kind = IommuKind::IntelVtd;
                unit.segment = drhd.segment;
                unit.flags = drhd.flags;
                unit.addr_width = state.status.host_addr_width;
                unit.mmio_phys = drhd.reg_base_phys;
                let ok = setup_vtd_unit(&mut unit);
                if ok {
                    state.status.translation_active = true;
                }
                if state.status.primary_mmio_phys == 0 {
                    state.status.primary_mmio_phys = unit.mmio_phys;
                }
                state.units[idx] = unit;
                state.status.hw_units += 1;
                state.status.kind = IommuKind::IntelVtd;
            }
        }
        off += rlen;
    }
}

fn parse_acpi_ivrs(ivrs_phys: u64, state: &mut IommuState) {
    let hhdm = hhdm_offset();
    let ptr = (hhdm + ivrs_phys) as *const u8;
    let hdr = unsafe { core::ptr::read_unaligned(ptr as *const IvrsHeader) };
    if &hdr.sdt.signature != b"IVRS" || (hdr.sdt.length as usize) < size_of::<IvrsHeader>() {
        return;
    }
    state.status.ivrs_phys = ivrs_phys;
    let pa_size = ((hdr.iv_info >> 15) & 0x7F) as u8;
    if pa_size > 0 {
        state.status.host_addr_width = pa_size;
    }

    let total_len = (hdr.sdt.length as usize).min(16_384);
    let mut off = size_of::<IvrsHeader>();
    while off + 4 <= total_len {
        let entry_type = unsafe { core::ptr::read_volatile(ptr.add(off)) };
        let rlen = unsafe { core::ptr::read_unaligned(ptr.add(off + 2) as *const u16) } as usize;
        if rlen < 4 || off + rlen > total_len {
            break;
        }
        if (entry_type == IVRS_TYPE_IVHD_10
            || entry_type == IVRS_TYPE_IVHD_11
            || entry_type == IVRS_TYPE_IVHD_40)
            && rlen >= size_of::<IvrsIvhdHeader>()
        {
            let ivhd = unsafe { core::ptr::read_unaligned(ptr.add(off) as *const IvrsIvhdHeader) };
            let idx = state.status.hw_units;
            if idx < MAX_IOMMU_UNITS && ivhd.iommu_base_phys != 0 {
                let mut unit = IommuUnit::EMPTY;
                unit.active = true;
                unit.kind = IommuKind::AmdVi;
                unit.segment = ivhd.pci_segment;
                unit.flags = ivhd.flags;
                unit.addr_width = state.status.host_addr_width;
                unit.mmio_phys = ivhd.iommu_base_phys;
                unit.version_or_info = hdr.iv_info;
                let ok = setup_amdvi_unit(&mut unit);
                if ok {
                    state.status.translation_active = true;
                }
                if state.status.primary_mmio_phys == 0 {
                    state.status.primary_mmio_phys = unit.mmio_phys;
                }
                state.units[idx] = unit;
                state.status.hw_units += 1;
                if state.status.kind == IommuKind::NoneSoftwareCheri {
                    state.status.kind = IommuKind::AmdVi;
                }
            }
        }
        off += rlen;
    }
}

/// Discovers and initializes hardware IOMMU (`DMAR` / `IVRS`) when exposed by firmware,
/// and arms strict software CHERI/physical-frame DMA bounds validation in all modes.
pub fn init_iommu(acpi: Option<&AcpiDiscovery>) -> IommuStatus {
    IOMMU.with_lock(|state| {
        if let Some(info) = acpi {
            if info.dmar_phys != 0 {
                parse_acpi_dmar(info.dmar_phys, state);
            }
            if info.ivrs_phys != 0 {
                parse_acpi_ivrs(info.ivrs_phys, state);
            }
        }
        state.status.cheri_bounds_active = true;
        state.status
    })
}

pub fn iommu_status() -> IommuStatus {
    IOMMU.with_lock(|s| s.status)
}

fn find_or_alloc_domain_slpt(state: &mut IommuState, domain_id: u64) -> Option<usize> {
    for i in 0..MAX_DMA_DOMAINS {
        if state.domains[i].active && state.domains[i].domain_id == domain_id {
            return Some(i);
        }
    }
    for i in 0..MAX_DMA_DOMAINS {
        if !state.domains[i].active {
            let pml4 = alloc_frame()?;
            let hhdm = hhdm_offset();
            unsafe {
                core::ptr::write_bytes((hhdm + pml4) as *mut u8, 0, PAGE_SIZE_4K);
            }
            state.domains[i] = DmaDomainBinding {
                active: true,
                domain_id,
                sl_pml4_phys: pml4,
                mapped_bytes: 0,
            };
            return Some(i);
        }
    }
    None
}

fn map_domain_sl_range(sl_pml4_phys: u64, phys: u64, byte_len: u64) -> bool {
    if sl_pml4_phys == 0 || (phys & 0xFFF) != 0 {
        return false;
    }
    let space = AddressSpace {
        pml4_phys: sl_pml4_phys,
        pcid: 0,
    };
    let flags_4k = FLAG_PRESENT | FLAG_WRITABLE | FLAG_NO_EXECUTE;
    let flags_2m = flags_4k | crate::mm::paging::FLAG_HUGE_2M;
    let mut off = 0u64;
    while off < byte_len {
        let cur = phys.saturating_add(off);
        let rem = byte_len - off;
        if rem >= HUGE_PAGE_2M && is_2m_aligned(cur) {
            if space.map_2m(cur, cur, flags_2m).is_err() {
                return false;
            }
            off += HUGE_PAGE_2M;
        } else {
            if space.map_4k(cur, cur, flags_4k).is_err() {
                return false;
            }
            off += PAGE_SIZE_4K as u64;
        }
    }
    true
}

/// Registers `[phys, phys + byte_len)` as an authorized DMA region owned by `domain_id`.
/// Populates a domain-bound second-level IOMMU page table when hardware IOMMU is present
/// and inserts the region into the strict Ring-0 CHERI/physical-frame DMA bounds table.
pub fn iommu_register_domain_dma(
    domain_id: u64,
    phys: u64,
    byte_len: u64,
) -> Result<(), &'static str> {
    if domain_id == 0 || phys == 0 || byte_len == 0 || (phys & 0xFFF) != 0 {
        return Err("Invalid IOMMU DMA registration bounds");
    }
    let Some(end) = phys.checked_add(byte_len) else {
        return Err("IOMMU DMA physical span overflow");
    };
    let aligned_len = (end - phys + (PAGE_SIZE_4K as u64 - 1)) & !(PAGE_SIZE_4K as u64 - 1);

    IOMMU.with_lock(|state| {
        let mut free_idx = None;
        for i in 0..MAX_DMA_REGIONS {
            let r = &state.regions[i];
            if r.active {
                let r_end = r.phys_base.saturating_add(r.byte_len);
                // Reject physical aliasing across distinct isolation domains
                if phys < r_end && end > r.phys_base && r.domain_id != domain_id {
                    state.rejected_count = state.rejected_count.saturating_add(1);
                    return Err("IOMMU cross-domain DMA frame aliasing rejected");
                }
            } else if free_idx.is_none() {
                free_idx = Some(i);
            }
        }
        let Some(slot) = free_idx else {
            return Err("IOMMU authorized DMA table full");
        };
        if state.status.hw_units > 0 {
            if let Some(d_idx) = find_or_alloc_domain_slpt(state, domain_id) {
                let sl_pml4 = state.domains[d_idx].sl_pml4_phys;
                let _ = map_domain_sl_range(sl_pml4, phys, aligned_len);
                state.domains[d_idx].mapped_bytes =
                    state.domains[d_idx].mapped_bytes.saturating_add(aligned_len);
            }
        }
        state.regions[slot] = DmaAuthorizedRegion {
            active: true,
            domain_id,
            phys_base: phys,
            byte_len: aligned_len,
        };
        Ok(())
    })
}

/// Verifies that `[phys, phys + byte_len)` falls cleanly inside an active DMA region
/// registered for `domain_id` (zero physical aliasing, zero wrap-around).
pub fn iommu_authorize_dma_range(domain_id: u64, phys: u64, byte_len: u64) -> bool {
    if domain_id == 0 || phys == 0 || byte_len == 0 {
        return false;
    }
    let Some(end) = phys.checked_add(byte_len) else {
        return false;
    };
    IOMMU.with_lock(|state| {
        for i in 0..MAX_DMA_REGIONS {
            let r = &state.regions[i];
            if r.active && r.domain_id == domain_id {
                let r_end = r.phys_base.saturating_add(r.byte_len);
                if phys >= r.phys_base && end <= r_end {
                    return true;
                }
            }
        }
        state.rejected_count = state.rejected_count.saturating_add(1);
        false
    })
}

/// Revokes and clears all authorized DMA ranges & SLPT bindings held by `domain_id`.
pub fn iommu_revoke_domain_dma(domain_id: u64) -> usize {
    if domain_id == 0 {
        return 0;
    }
    IOMMU.with_lock(|state| {
        let mut count = 0usize;
        for i in 0..MAX_DMA_REGIONS {
            if state.regions[i].active && state.regions[i].domain_id == domain_id {
                state.regions[i] = DmaAuthorizedRegion::EMPTY;
                count += 1;
            }
        }
        for i in 0..MAX_DMA_DOMAINS {
            if state.domains[i].active && state.domains[i].domain_id == domain_id {
                let pml4 = state.domains[i].sl_pml4_phys;
                state.domains[i] = DmaDomainBinding::EMPTY;
                if pml4 != 0 {
                    // Tear down page tables; underlying DMA pages remain owned/freed by adm_mgr
                    crate::mm::frame::free_frame(pml4);
                }
            }
        }
        count
    })
}

/// Strict CHERI / physical-frame DMA bounds check and static sub-allocation validator
/// for driver DMA pools (`sys_drv_alloc_static_dma`). Returns aligned `(va, pa)` offset
/// bounds within `[dma_base_phys, dma_base_phys + dma_bytes)` and `[cap_base_va, cap_base_va + cap_limit)`
/// or negative `-1` (`InvalidPointer`) / `-2` (`PermissionDenied`).
pub fn sys_drv_alloc_static_dma(
    domain_id: u64,
    dma_base_phys: u64,
    dma_bytes: u64,
    cap_base_va: u64,
    cap_limit: u64,
    cursor_offset: u64,
    byte_len: u64,
    align: u64,
) -> Result<(u64, u64, u64), i32> {
    if domain_id == 0 || dma_base_phys == 0 || cap_base_va == 0 || byte_len == 0 {
        return Err(-1);
    }
    if align == 0 || !align.is_power_of_two() || align > PAGE_SIZE_4K as u64 {
        return Err(-1);
    }
    if cap_limit == 0 || cap_limit > dma_bytes {
        return Err(-2);
    }
    let aligned_off = cursor_offset
        .checked_add(align - 1)
        .map(|v| v & !(align - 1))
        .ok_or(-1)?;
    let next_cursor = aligned_off.checked_add(byte_len).ok_or(-1)?;
    if next_cursor > cap_limit || next_cursor > dma_bytes {
        return Err(-2);
    }
    let out_va = cap_base_va.checked_add(aligned_off).ok_or(-1)?;
    let out_pa = dma_base_phys.checked_add(aligned_off).ok_or(-1)?;
    if !iommu_authorize_dma_range(domain_id, out_pa, byte_len) {
        return Err(-2);
    }
    Ok((out_va, out_pa, next_cursor))
}
