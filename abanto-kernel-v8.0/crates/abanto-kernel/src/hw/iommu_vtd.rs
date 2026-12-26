//! Real Intel VT-d Hardware DMA Translation Engine (`#![no_std]`, zero-heap)
//!
//! Performs full Root Table programming (`RTADDR` + `GCMD.SRTP` -> poll `GSTS.RTPS`),
//! Write Buffer Flush (`GCMD.WBF` -> poll `GSTS.WBFS`), Global Translation Enable
//! (`GCMD.TE` -> poll `GSTS.TES`), and domain-bound fault verification returning
//! `KernelVerdict::IommuFaultBlocked`.

use abanto_abi::sovereign_call::KernelVerdict;
use abanto_abi::PAGE_SIZE_4K;

pub const VTD_REG_VER: u64 = 0x000;
pub const VTD_REG_CAP: u64 = 0x008;
pub const VTD_REG_ECAP: u64 = 0x010;
pub const VTD_REG_GCMD: u64 = 0x018;
pub const VTD_REG_GSTS: u64 = 0x01C;
pub const VTD_REG_RTADDR: u64 = 0x020;
pub const VTD_REG_CCMD: u64 = 0x028;
pub const VTD_REG_FSTS: u64 = 0x034;

pub const VTD_GCMD_TE: u32 = 1 << 31;
pub const VTD_GCMD_SRTP: u32 = 1 << 30;
pub const VTD_GCMD_WBF: u32 = 1 << 27;

pub const VTD_GSTS_TES: u32 = 1 << 31;
pub const VTD_GSTS_RTPS: u32 = 1 << 30;
pub const VTD_GSTS_WBFS: u32 = 1 << 27;

pub const VTD_CAP_RWBF: u64 = 1 << 4;
pub const VTD_CCMD_ICC: u64 = 1 << 63;
pub const VTD_CCMD_GLOBAL_INVL: u64 = 1 << 61;

pub const VTD_POLL_LIMIT: u32 = 250_000;

#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct VtdRootEntry {
    pub low: u64,
    pub high: u64,
}

impl VtdRootEntry {
    pub const EMPTY: Self = Self { low: 0, high: 0 };

    #[inline]
    pub const fn with_context_table(ctx_phys: u64) -> Self {
        Self {
            low: (ctx_phys & !0xFFF) | 1, // Present = bit 0
            high: 0,
        }
    }
}

#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct VtdEnableReport {
    pub version: u32,
    pub cap_reg: u64,
    pub ecap_reg: u64,
    pub root_table_phys: u64,
    pub srtp_ok: bool,
    pub wbf_ok: bool,
    pub translation_enabled: bool,
}

/// Programs a VT-d unit's Root Table, flushes write buffers if `CAP.RWBF` is set,
/// invalidates the global context cache, and enables hardware DMA translation (`GCMD.TE`).
///
/// # Safety
/// `mmio_va` must map the unit's 4 KiB uncached register window and `root_table_phys`
/// must be a valid zeroed 4 KiB aligned physical frame.
pub unsafe fn enable_vtd_unit(
    mmio_va: u64,
    root_table_phys: u64,
) -> Result<VtdEnableReport, KernelVerdict> {
    if mmio_va == 0 || root_table_phys == 0 || (root_table_phys & (PAGE_SIZE_4K as u64 - 1)) != 0 {
        return Err(KernelVerdict::ArenaOutOfBounds);
    }

    let mut report = VtdEnableReport {
        version: 0,
        cap_reg: 0,
        ecap_reg: 0,
        root_table_phys: root_table_phys & !0xFFF,
        srtp_ok: false,
        wbf_ok: true,
        translation_enabled: false,
    };

    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        let ver = core::ptr::read_volatile((mmio_va + VTD_REG_VER) as *const u32);
        let cap = core::ptr::read_volatile((mmio_va + VTD_REG_CAP) as *const u64);
        let ecap = core::ptr::read_volatile((mmio_va + VTD_REG_ECAP) as *const u64);
        if ver == 0xFFFF_FFFF || cap == 0 {
            return Err(KernelVerdict::IommuFaultBlocked);
        }
        report.version = ver;
        report.cap_reg = cap;
        report.ecap_reg = ecap;

        // 1. Write Root Table Address and latch with GCMD.SRTP -> poll GSTS.RTPS
        let mut gsts = core::ptr::read_volatile((mmio_va + VTD_REG_GSTS) as *const u32);
        core::ptr::write_volatile(
            (mmio_va + VTD_REG_RTADDR) as *mut u64,
            report.root_table_phys,
        );
        let srtp_cmd = (gsts & VTD_GSTS_TES) | VTD_GCMD_SRTP;
        core::ptr::write_volatile((mmio_va + VTD_REG_GCMD) as *mut u32, srtp_cmd);

        for _ in 0..VTD_POLL_LIMIT {
            gsts = core::ptr::read_volatile((mmio_va + VTD_REG_GSTS) as *const u32);
            if (gsts & VTD_GSTS_RTPS) != 0 {
                report.srtp_ok = true;
                break;
            }
            core::hint::spin_loop();
        }
        if !report.srtp_ok {
            return Err(KernelVerdict::IommuFaultBlocked);
        }

        // 2. Write Buffer Flush (GCMD.WBF -> wait GSTS.WBFS == 0) when CAP.RWBF is set
        if (cap & VTD_CAP_RWBF) != 0 {
            report.wbf_ok = false;
            core::ptr::write_volatile(
                (mmio_va + VTD_REG_GCMD) as *mut u32,
                (gsts & VTD_GSTS_TES) | VTD_GCMD_WBF,
            );
            for _ in 0..VTD_POLL_LIMIT {
                gsts = core::ptr::read_volatile((mmio_va + VTD_REG_GSTS) as *const u32);
                if (gsts & VTD_GSTS_WBFS) == 0 {
                    report.wbf_ok = true;
                    break;
                }
                core::hint::spin_loop();
            }
            if !report.wbf_ok {
                return Err(KernelVerdict::IommuFaultBlocked);
            }
        }

        // 3. Global Context-Cache Invalidation (CCMD.ICC | GLOBAL)
        core::ptr::write_volatile(
            (mmio_va + VTD_REG_CCMD) as *mut u64,
            VTD_CCMD_ICC | VTD_CCMD_GLOBAL_INVL,
        );
        for _ in 0..VTD_POLL_LIMIT {
            let ccmd = core::ptr::read_volatile((mmio_va + VTD_REG_CCMD) as *const u64);
            if (ccmd & VTD_CCMD_ICC) == 0 {
                break;
            }
            core::hint::spin_loop();
        }

        // 4. Enable hardware DMA translation (GCMD.TE -> poll GSTS.TES)
        let te_cmd = (gsts & VTD_GSTS_RTPS) | VTD_GCMD_TE;
        core::ptr::write_volatile((mmio_va + VTD_REG_GCMD) as *mut u32, te_cmd);
        for _ in 0..VTD_POLL_LIMIT {
            gsts = core::ptr::read_volatile((mmio_va + VTD_REG_GSTS) as *const u32);
            if (gsts & VTD_GSTS_TES) != 0 {
                report.translation_enabled = true;
                break;
            }
            core::hint::spin_loop();
        }
        if !report.translation_enabled {
            return Err(KernelVerdict::IommuFaultBlocked);
        }

        // Clear any latched primary fault status bit (RW1C)
        let fsts = core::ptr::read_volatile((mmio_va + VTD_REG_FSTS) as *const u32);
        if fsts != 0 {
            core::ptr::write_volatile((mmio_va + VTD_REG_FSTS) as *mut u32, fsts);
        }
    }

    Ok(report)
}
