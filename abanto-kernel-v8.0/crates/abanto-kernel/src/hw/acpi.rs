//! ACPI RSDP / RSDT / XSDT & MCFG (PCIe ECAM) Table Parser

use crate::mm::frame::hhdm_offset;
use core::mem::size_of;

#[repr(C, packed)]
#[derive(Copy, Clone)]
pub struct RsdpV1 {
    pub signature: [u8; 8],
    pub checksum: u8,
    pub oem_id: [u8; 6],
    pub revision: u8,
    pub rsdt_address: u32,
}

#[repr(C, packed)]
#[derive(Copy, Clone)]
pub struct RsdpV2 {
    pub v1: RsdpV1,
    pub length: u32,
    pub xsdt_address: u64,
    pub extended_checksum: u8,
    pub reserved: [u8; 3],
}

#[repr(C, packed)]
#[derive(Copy, Clone)]
pub struct AcpiSdtHeader {
    pub signature: [u8; 4],
    pub length: u32,
    pub revision: u8,
    pub checksum: u8,
    pub oem_id: [u8; 6],
    pub oem_table_id: [u8; 8],
    pub oem_revision: u32,
    pub creator_id: u32,
    pub creator_revision: u32,
}

#[repr(C, packed)]
#[derive(Copy, Clone)]
pub struct McfgAllocation {
    pub base_address: u64,
    pub pci_segment_group: u16,
    pub start_bus: u8,
    pub end_bus: u8,
    pub reserved: u32,
}

#[derive(Copy, Clone)]
pub struct EcamRegion {
    pub base_phys: u64,
    pub segment: u16,
    pub start_bus: u8,
    pub end_bus: u8,
}

#[derive(Copy, Clone)]
pub struct AcpiPmInfo {
    pub pm1a_cnt_blk: u16,
    pub pm1b_cnt_blk: u16,
    pub slp_typ_s3: u8,
    pub slp_typ_s5: u8,
    pub reset_port: u16,
}

impl AcpiPmInfo {
    pub const DEFAULT: Self = Self {
        pm1a_cnt_blk: 0x604,
        pm1b_cnt_blk: 0,
        slp_typ_s3: 1,
        slp_typ_s5: 0,
        reset_port: 0xCF9,
    };
}

pub const MAX_SRAT_CPUS: usize = 64;
pub const MAX_SRAT_MEM_RANGES: usize = 32;
pub const MAX_NUMA_NODES: usize = 8;

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct SratCpuAffinity {
    pub lapic_id: u32,
    pub numa_node: u8,
}

impl SratCpuAffinity {
    pub const EMPTY: Self = Self {
        lapic_id: 0,
        numa_node: 0,
    };
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct SratMemAffinity {
    pub base_phys: u64,
    pub length: u64,
    pub numa_node: u8,
}

impl SratMemAffinity {
    pub const EMPTY: Self = Self {
        base_phys: 0,
        length: 0,
        numa_node: 0,
    };
}

pub struct AcpiDiscovery {
    pub rsdp_phys: u64,
    pub revision: u8,
    pub ecam_count: usize,
    pub ecam_regions: [EcamRegion; 8],
    pub pm_info: AcpiPmInfo,
    pub dmar_phys: u64,
    pub ivrs_phys: u64,
    pub has_srat: bool,
    pub numa_node_count: usize,
    pub srat_cpu_count: usize,
    pub srat_cpus: [SratCpuAffinity; MAX_SRAT_CPUS],
    pub srat_mem_count: usize,
    pub srat_mem_ranges: [SratMemAffinity; MAX_SRAT_MEM_RANGES],
}

impl AcpiDiscovery {
    /// Returns the SRAT NUMA node ID for `lapic_id`, defaulting to node `0` under UMA.
    pub fn numa_node_for_lapic(&self, lapic_id: u32) -> u8 {
        for i in 0..self.srat_cpu_count {
            if self.srat_cpus[i].lapic_id == lapic_id {
                return self.srat_cpus[i].numa_node;
            }
        }
        0
    }
}

fn verify_checksum(ptr: *const u8, len: usize) -> bool {
    let mut sum: u8 = 0;
    for i in 0..len {
        sum = sum.wrapping_add(unsafe { core::ptr::read_volatile(ptr.add(i)) });
    }
    sum == 0
}

pub fn discover_acpi(rsdp_ptr: *const u8) -> Option<AcpiDiscovery> {
    if rsdp_ptr.is_null() {
        return None;
    }
    let hhdm = hhdm_offset();
    let rsdp_addr = rsdp_ptr as u64;
    let rsdp_virt = if rsdp_addr >= hhdm {
        rsdp_ptr
    } else {
        (hhdm + rsdp_addr) as *const u8
    };
    let rsdp_phys = if rsdp_addr >= hhdm {
        rsdp_addr - hhdm
    } else {
        rsdp_addr
    };

    let v1 = unsafe { core::ptr::read_unaligned(rsdp_virt as *const RsdpV1) };
    if &v1.signature != b"RSD PTR " || !verify_checksum(rsdp_virt, size_of::<RsdpV1>()) {
        return None;
    }

    let mut discovery = AcpiDiscovery {
        rsdp_phys,
        revision: v1.revision,
        ecam_count: 0,
        ecam_regions: [EcamRegion {
            base_phys: 0,
            segment: 0,
            start_bus: 0,
            end_bus: 0,
        }; 8],
        pm_info: AcpiPmInfo::DEFAULT,
        dmar_phys: 0,
        ivrs_phys: 0,
        has_srat: false,
        numa_node_count: 1,
        srat_cpu_count: 0,
        srat_cpus: [SratCpuAffinity::EMPTY; MAX_SRAT_CPUS],
        srat_mem_count: 0,
        srat_mem_ranges: [SratMemAffinity::EMPTY; MAX_SRAT_MEM_RANGES],
    };

    if v1.revision >= 2 {
        let v2 = unsafe { core::ptr::read_unaligned(rsdp_virt as *const RsdpV2) };
        let len = (v2.length as usize).max(size_of::<RsdpV2>()).min(4096);
        if verify_checksum(rsdp_virt, len) && v2.xsdt_address != 0 {
            walk_xsdt(v2.xsdt_address, hhdm, &mut discovery);
            return Some(discovery);
        }
    }

    if v1.rsdt_address != 0 {
        walk_rsdt(v1.rsdt_address as u64, hhdm, &mut discovery);
    }
    Some(discovery)
}

fn walk_xsdt(xsdt_phys: u64, hhdm: u64, out: &mut AcpiDiscovery) {
    let hdr_ptr = (hhdm + xsdt_phys) as *const u8;
    let hdr = unsafe { core::ptr::read_unaligned(hdr_ptr as *const AcpiSdtHeader) };
    if &hdr.signature != b"XSDT" || !verify_checksum(hdr_ptr, hdr.length as usize) {
        return;
    }
    let payload_bytes = (hdr.length as usize).saturating_sub(size_of::<AcpiSdtHeader>());
    let entries = payload_bytes / 8;
    let table_ptrs = unsafe { hdr_ptr.add(size_of::<AcpiSdtHeader>()) as *const u64 };
    for i in 0..entries {
        let sdt_phys = unsafe { core::ptr::read_unaligned(table_ptrs.add(i)) };
        inspect_sdt(sdt_phys, hhdm, out);
    }
}

fn walk_rsdt(rsdt_phys: u64, hhdm: u64, out: &mut AcpiDiscovery) {
    let hdr_ptr = (hhdm + rsdt_phys) as *const u8;
    let hdr = unsafe { core::ptr::read_unaligned(hdr_ptr as *const AcpiSdtHeader) };
    if &hdr.signature != b"RSDT" || !verify_checksum(hdr_ptr, hdr.length as usize) {
        return;
    }
    let payload_bytes = (hdr.length as usize).saturating_sub(size_of::<AcpiSdtHeader>());
    let entries = payload_bytes / 4;
    let table_ptrs = unsafe { hdr_ptr.add(size_of::<AcpiSdtHeader>()) as *const u32 };
    for i in 0..entries {
        let sdt_phys = unsafe { core::ptr::read_unaligned(table_ptrs.add(i)) } as u64;
        inspect_sdt(sdt_phys, hhdm, out);
    }
}

fn inspect_sdt(sdt_phys: u64, hhdm: u64, out: &mut AcpiDiscovery) {
    if sdt_phys == 0 {
        return;
    }
    let ptr = (hhdm + sdt_phys) as *const u8;
    let hdr = unsafe { core::ptr::read_unaligned(ptr as *const AcpiSdtHeader) };
    if !verify_checksum(ptr, hdr.length as usize) {
        return;
    }
    if &hdr.signature == b"MCFG" {
        // MCFG header has 36-byte SDT header + 8-byte reserved field = 44 bytes before allocations.
        let offset = size_of::<AcpiSdtHeader>() + 8;
        if (hdr.length as usize) > offset {
            let count = ((hdr.length as usize) - offset) / size_of::<McfgAllocation>();
            let alloc_ptr = unsafe { ptr.add(offset) as *const McfgAllocation };
            for i in 0..count {
                if out.ecam_count >= out.ecam_regions.len() {
                    break;
                }
                let m = unsafe { core::ptr::read_unaligned(alloc_ptr.add(i)) };
                out.ecam_regions[out.ecam_count] = EcamRegion {
                    base_phys: m.base_address,
                    segment: m.pci_segment_group,
                    start_bus: m.start_bus,
                    end_bus: m.end_bus,
                };
                out.ecam_count += 1;
            }
        }
    } else if &hdr.signature == b"FACP" {
        let len = hdr.length as usize;
        // FADT PM1a_CNT_BLK (offset 64) & PM1b_CNT_BLK (offset 68)
        if len >= 72 {
            let pm1a = unsafe { core::ptr::read_unaligned(ptr.add(64) as *const u32) };
            let pm1b = unsafe { core::ptr::read_unaligned(ptr.add(68) as *const u32) };
            if pm1a != 0 && pm1a <= 0xFFFF {
                out.pm_info.pm1a_cnt_blk = pm1a as u16;
            }
            if pm1b != 0 && pm1b <= 0xFFFF {
                out.pm_info.pm1b_cnt_blk = pm1b as u16;
            }
        }
        // ACPI 2.0+ X_PM1a_CNT_BLK Generic Address Structure at offset 172 (if legacy PM1a was 0)
        if out.pm_info.pm1a_cnt_blk == 0 && len >= 184 {
            let space_id = unsafe { core::ptr::read_volatile(ptr.add(172)) };
            let addr = unsafe { core::ptr::read_unaligned(ptr.add(176) as *const u64) };
            if space_id == 1 && addr != 0 && addr <= 0xFFFF {
                out.pm_info.pm1a_cnt_blk = addr as u16;
            }
        }
        // ACPI 2.0+ Reset Register GAS at offset 116
        if len >= 128 {
            let space_id = unsafe { core::ptr::read_volatile(ptr.add(116)) };
            let addr = unsafe { core::ptr::read_unaligned(ptr.add(120) as *const u64) };
            if space_id == 1 && addr != 0 && addr <= 0xFFFF {
                out.pm_info.reset_port = addr as u16;
            }
        }
        // Extract DSDT physical address (X_DSDT at 140 or legacy DSDT at 40) to find _S5_ / _S3_
        let dsdt_phys = if len >= 148 {
            let x_dsdt = unsafe { core::ptr::read_unaligned(ptr.add(140) as *const u64) };
            if x_dsdt != 0 {
                x_dsdt
            } else {
                unsafe { core::ptr::read_unaligned(ptr.add(40) as *const u32) as u64 }
            }
        } else if len >= 44 {
            unsafe { core::ptr::read_unaligned(ptr.add(40) as *const u32) as u64 }
        } else {
            0
        };
        if dsdt_phys != 0 && dsdt_phys < 0x1_0000_0000 {
            let dsdt_ptr = (hhdm + dsdt_phys) as *const u8;
            let dsdt_hdr = unsafe { core::ptr::read_unaligned(dsdt_ptr as *const AcpiSdtHeader) };
            if &dsdt_hdr.signature == b"DSDT" && (dsdt_hdr.length as usize) <= 131_072 {
                let dlen = dsdt_hdr.length as usize;
                let aml = unsafe { core::slice::from_raw_parts(dsdt_ptr, dlen) };
                if let Some(s5) = parse_aml_sleep_type(aml, b"_S5_") {
                    out.pm_info.slp_typ_s5 = s5;
                }
                if let Some(s3) = parse_aml_sleep_type(aml, b"_S3_") {
                    out.pm_info.slp_typ_s3 = s3;
                }
            }
        }
    } else if &hdr.signature == b"DMAR" {
        out.dmar_phys = sdt_phys;
    } else if &hdr.signature == b"IVRS" {
        out.ivrs_phys = sdt_phys;
    } else if &hdr.signature == b"SRAT" {
        parse_srat_table(ptr, hdr.length as usize, out);
    }
}

fn map_srat_domain_to_node(seen_domains: &mut [u32; MAX_NUMA_NODES], seen_len: &mut usize, raw_domain: u32) -> u8 {
    for idx in 0..*seen_len {
        if seen_domains[idx] == raw_domain {
            return idx as u8;
        }
    }
    if *seen_len < MAX_NUMA_NODES {
        let idx = *seen_len;
        seen_domains[idx] = raw_domain;
        *seen_len += 1;
        idx as u8
    } else {
        (raw_domain as usize % MAX_NUMA_NODES) as u8
    }
}

fn parse_srat_table(ptr: *const u8, total_len: usize, out: &mut AcpiDiscovery) {
    // SRAT header is 36-byte AcpiSdtHeader + 4-byte reserved + 8-byte reserved = 48 bytes.
    const SRAT_HEADER_BYTES: usize = 48;
    if total_len <= SRAT_HEADER_BYTES {
        return;
    }
    out.has_srat = true;
    let bytes = unsafe { core::slice::from_raw_parts(ptr, total_len) };
    let mut seen_domains = [0u32; MAX_NUMA_NODES];
    let mut seen_len = 0usize;
    let mut off = SRAT_HEADER_BYTES;

    while off + 2 <= bytes.len() {
        let rec_type = bytes[off];
        let rec_len = bytes[off + 1] as usize;
        if rec_len < 2 || off + rec_len > bytes.len() {
            break;
        }
        let rec = &bytes[off..off + rec_len];
        match rec_type {
            // Type 0: Processor Local APIC / SAPIC Affinity (length >= 16)
            0 if rec_len >= 16 => {
                let flags = u32::from_le_bytes([rec[4], rec[5], rec[6], rec[7]]);
                if (flags & 1) != 0 && out.srat_cpu_count < MAX_SRAT_CPUS {
                    let dom = (rec[2] as u32)
                        | ((rec[9] as u32) << 8)
                        | ((rec[10] as u32) << 16)
                        | ((rec[11] as u32) << 24);
                    let apic_id = rec[3] as u32;
                    let node = map_srat_domain_to_node(&mut seen_domains, &mut seen_len, dom);
                    out.srat_cpus[out.srat_cpu_count] = SratCpuAffinity {
                        lapic_id: apic_id,
                        numa_node: node,
                    };
                    out.srat_cpu_count += 1;
                }
            }
            // Type 1: Memory Affinity (length >= 40)
            1 if rec_len >= 40 => {
                let flags = u32::from_le_bytes([rec[28], rec[29], rec[30], rec[31]]);
                if (flags & 1) != 0 && out.srat_mem_count < MAX_SRAT_MEM_RANGES {
                    let dom = u32::from_le_bytes([rec[2], rec[3], rec[4], rec[5]]);
                    let base = u64::from_le_bytes([
                        rec[8], rec[9], rec[10], rec[11], rec[12], rec[13], rec[14], rec[15],
                    ]);
                    let len = u64::from_le_bytes([
                        rec[16], rec[17], rec[18], rec[19], rec[20], rec[21], rec[22], rec[23],
                    ]);
                    if len > 0 {
                        let node = map_srat_domain_to_node(&mut seen_domains, &mut seen_len, dom);
                        out.srat_mem_ranges[out.srat_mem_count] = SratMemAffinity {
                            base_phys: base,
                            length: len,
                            numa_node: node,
                        };
                        out.srat_mem_count += 1;
                    }
                }
            }
            // Type 2: Processor Local x2APIC Affinity (length >= 24)
            2 if rec_len >= 24 => {
                let flags = u32::from_le_bytes([rec[12], rec[13], rec[14], rec[15]]);
                if (flags & 1) != 0 && out.srat_cpu_count < MAX_SRAT_CPUS {
                    let dom = u32::from_le_bytes([rec[4], rec[5], rec[6], rec[7]]);
                    let x2apic_id = u32::from_le_bytes([rec[8], rec[9], rec[10], rec[11]]);
                    let node = map_srat_domain_to_node(&mut seen_domains, &mut seen_len, dom);
                    out.srat_cpus[out.srat_cpu_count] = SratCpuAffinity {
                        lapic_id: x2apic_id,
                        numa_node: node,
                    };
                    out.srat_cpu_count += 1;
                }
            }
            _ => {}
        }
        off += rec_len;
    }

    out.numa_node_count = seen_len.max(1);
}

fn parse_aml_sleep_type(aml: &[u8], name: &[u8; 4]) -> Option<u8> {
    if aml.len() < 12 {
        return None;
    }
    let limit = aml.len().saturating_sub(8);
    for i in 0..limit {
        if &aml[i..i + 4] == name && aml[i + 4] == 0x12 {
            // PackageOp (0x12) -> PkgLength -> NumElements -> SLP_TYPa
            let pkg_lead = aml[i + 5];
            let pkg_len_bytes = ((pkg_lead >> 6) & 0x03) as usize + 1;
            let val_idx = i + 5 + pkg_len_bytes + 1; // skip PkgLength + NumElements
            if val_idx < aml.len() {
                return match aml[val_idx] {
                    0x00 => Some(0),
                    0x01 => Some(1),
                    0x0A if val_idx + 1 < aml.len() => Some(aml[val_idx + 1] & 0x07),
                    b if b <= 7 => Some(b),
                    _ => None,
                };
            }
        }
    }
    None
}
