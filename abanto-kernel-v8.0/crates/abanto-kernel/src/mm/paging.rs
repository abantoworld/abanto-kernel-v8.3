//! x86_64 4-Level Paging (PML4 -> PDPT -> PD -> PT) with Per-Domain CR3 Isolation,
//! Hardware PCID / INVPCID Acceleration, and 2 MiB / 1 GiB Huge Pages.

use crate::mm::frame::{alloc_frame, hhdm_offset};
use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};

pub const FLAG_PRESENT: u64 = 1 << 0;
pub const FLAG_WRITABLE: u64 = 1 << 1;
pub const FLAG_USER: u64 = 1 << 2;
pub const FLAG_WRITE_THROUGH: u64 = 1 << 3;
pub const FLAG_CACHE_DISABLE: u64 = 1 << 4;
pub const FLAG_PAT: u64 = 1 << 7;
/// Page Size bit in a PD entry (`PDE_PS = 1 << 7`) enabling 2 MiB huge-page translation.
pub const FLAG_HUGE_2M: u64 = 1 << 7;
/// Page Size bit in a PDPT entry (`PDPT_PS = 1 << 7`) enabling 1 GiB huge-page translation.
pub const FLAG_HUGE_1G: u64 = 1 << 7;
/// PAT bit inside a 2 MiB PDE / 1 GiB PDPTE (relocated to bit 12 because bit 7 holds PS).
pub const FLAG_PAT_2M: u64 = 1 << 12;
pub const FLAG_PAT_1G: u64 = 1 << 12;
/// PAT index 4 (`PAT=1, PCD=0, PWT=0`) programmed to Write-Combining (`0x01`) by `init_pat_wc()`.
pub const FLAG_WRITE_COMBINING: u64 = FLAG_PAT;
/// Software-defined PTE/PDE bit marking borrowed frames (e.g. zero-copy grants / shared MMIO)
/// so peer address-space teardown never double-frees owner physical frames.
pub const FLAG_BORROWED: u64 = 1 << 9;
pub const FLAG_NO_EXECUTE: u64 = 1 << 63;

/// CR3 bit 63 (`NO_FLUSH`): suppresses TLB invalidation on CR3 load when `CR4.PCIDE == 1`.
pub const CR3_NO_FLUSH: u64 = 1 << 63;
/// Mask extracting the 12-bit Process-Context Identifier (`1..=4095` for user domains).
pub const CR3_PCID_MASK: u64 = 0x0000_0000_0000_0FFF;
/// `CR4.PCIDE` (bit 17): enables hardware PCID tagging of TLB entries.
pub const CR4_PCIDE: u64 = 1 << 17;

/// 2 MiB huge-page span and physical/virtual alignment masks.
pub const HUGE_PAGE_2M: u64 = 2 * 1024 * 1024;
pub const HUGE_2M_MASK: u64 = 0x000F_FFFF_FFE0_0000;
pub const HUGE_2M_OFFSET_MASK: u64 = HUGE_PAGE_2M - 1;

/// 1 GiB huge-page span and physical/virtual alignment masks.
pub const HUGE_PAGE_1G: u64 = 1024 * 1024 * 1024;
pub const HUGE_1G_MASK: u64 = 0x000F_FFFF_C000_0000;
pub const HUGE_1G_OFFSET_MASK: u64 = HUGE_PAGE_1G - 1;

const ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;
const IA32_PAT_MSR: u32 = 0x277;

const INVPCID_SINGLE_ADDR: u64 = 0;
const INVPCID_SINGLE_CONTEXT: u64 = 1;
const INVPCID_ALL_INCL_GLOBAL: u64 = 2;

static PAT_WC_ACTIVE: AtomicBool = AtomicBool::new(false);
static PCID_ENABLED: AtomicBool = AtomicBool::new(false);
static INVPCID_ENABLED: AtomicBool = AtomicBool::new(false);
static PAGE_1G_ENABLED: AtomicBool = AtomicBool::new(false);
static NEXT_PCID: AtomicU16 = AtomicU16::new(1);
static PCID_WRAP_COUNT: AtomicU64 = AtomicU64::new(0);

/// Hardware paging capability summary detected at boot via CPUID.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct PagingHardwareCaps {
    pub pcid_supported: bool,
    pub pcid_active: bool,
    pub invpcid_supported: bool,
    pub invpcid_active: bool,
    pub huge_pages_2m: bool,
    pub page_1g_supported: bool,
    pub page_1g_active: bool,
}

impl PagingHardwareCaps {
    pub const FALLBACK: Self = Self {
        pcid_supported: false,
        pcid_active: false,
        invpcid_supported: false,
        invpcid_active: false,
        huge_pages_2m: true,
        page_1g_supported: false,
        page_1g_active: false,
    };
}

/// Statistics returned by mixed 1 GiB / 2 MiB / 4 KiB region mapping helpers.
#[derive(Copy, Clone, Eq, PartialEq, Debug, Default)]
pub struct HugeMapStats {
    pub pages_1g: usize,
    pub pages_2m: usize,
    pub pages_4k: usize,
}

#[repr(C, align(16))]
struct InvpcidDescriptor {
    pcid: u64,
    addr: u64,
}

/// Programs `IA32_PAT` entry PA4 (bits 39:32) to Write-Combining (`0x01`),
/// preserving all other reset default memory-type entries (PA0..PA3, PA5..PA7).
pub fn init_pat_wc() {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        let max_std = core::arch::x86_64::__cpuid(0x0000_0000).eax;
        if max_std >= 1 {
            let leaf1 = core::arch::x86_64::__cpuid(0x0000_0001);
            // CPUID.01H:EDX[16] indicates PAT MSR support.
            if (leaf1.edx & (1 << 16)) != 0 {
                let pat = crate::arch::cpu::rdmsr(IA32_PAT_MSR);
                let new_pat = (pat & !(0xFFu64 << 32)) | (0x01u64 << 32);
                crate::arch::cpu::wrmsr(IA32_PAT_MSR, new_pat);
                PAT_WC_ACTIVE.store(true, Ordering::Release);
            }
        }
    }
}

/// Detects CPUID `01H:ECX[17]` (`PCID`), `07H:EBX[10]` (`INVPCID`), and
/// `8000_0001H:EDX[26]` (`Page1GB`), enables `CR4.PCIDE` when supported, and
/// safely falls back to full `CR3` flushing + 2 MiB/4 KiB paging on QEMU TCG.
pub fn init_pcid_and_huge_pages() -> PagingHardwareCaps {
    let mut caps = PagingHardwareCaps::FALLBACK;

    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        let max_std = core::arch::x86_64::__cpuid(0x0000_0000).eax;
        if max_std >= 1 {
            let leaf1 = core::arch::x86_64::__cpuid(0x0000_0001);
            caps.pcid_supported = (leaf1.ecx & (1 << 17)) != 0;
        }
        if max_std >= 7 {
            let leaf7 = core::arch::x86_64::__cpuid_count(0x0000_0007, 0);
            caps.invpcid_supported = (leaf7.ebx & (1 << 10)) != 0;
        }

        let max_ext = core::arch::x86_64::__cpuid(0x8000_0000).eax;
        if max_ext >= 0x8000_0001 {
            let ext1 = core::arch::x86_64::__cpuid(0x8000_0001);
            caps.page_1g_supported = (ext1.edx & (1 << 26)) != 0;
            caps.page_1g_active = caps.page_1g_supported;
        }

        if caps.pcid_supported {
            // Intel SDM Vol. 3A 4.10.1: CR3[11:0] must be 0 when setting CR4.PCIDE 0 -> 1.
            let mut raw_cr3: u64;
            core::arch::asm!("mov {}, cr3", out(reg) raw_cr3, options(nomem, nostack));
            if (raw_cr3 & CR3_PCID_MASK) != 0 {
                let clean_cr3 = raw_cr3 & ADDR_MASK;
                core::arch::asm!("mov cr3, {}", in(reg) clean_cr3, options(nostack, preserves_flags));
            }
            let mut cr4: u64;
            core::arch::asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack));
            if (cr4 & CR4_PCIDE) == 0 {
                cr4 |= CR4_PCIDE;
                core::arch::asm!("mov cr4, {}", in(reg) cr4, options(nomem, nostack));
            }
            caps.pcid_active = true;
            caps.invpcid_active = caps.invpcid_supported;
        }
    }

    PCID_ENABLED.store(caps.pcid_active, Ordering::Release);
    INVPCID_ENABLED.store(caps.invpcid_active, Ordering::Release);
    PAGE_1G_ENABLED.store(caps.page_1g_active, Ordering::Release);
    caps
}

#[inline(always)]
pub fn pcid_is_active() -> bool {
    PCID_ENABLED.load(Ordering::Acquire)
}

#[inline(always)]
pub fn invpcid_is_active() -> bool {
    INVPCID_ENABLED.load(Ordering::Acquire)
}

#[inline(always)]
pub fn page_1g_is_active() -> bool {
    PAGE_1G_ENABLED.load(Ordering::Acquire)
}

/// Mirrors BSP's `CR4.PCIDE` and `IA32_PAT` Write-Combining state onto an AP core
/// before the AP loads any PCID-tagged `CR3` register.
pub fn enable_pcid_and_pat_on_ap() {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        let max_std = core::arch::x86_64::__cpuid(0x0000_0000).eax;
        let has_pcid = if max_std >= 1 {
            (core::arch::x86_64::__cpuid(0x0000_0001).ecx & (1 << 17)) != 0
        } else {
            false
        };
        if pcid_is_active() && has_pcid {
            let mut raw_cr3: u64;
            core::arch::asm!("mov {}, cr3", out(reg) raw_cr3, options(nomem, nostack));
            if (raw_cr3 & CR3_PCID_MASK) != 0 {
                let clean = raw_cr3 & ADDR_MASK;
                core::arch::asm!("mov cr3, {}", in(reg) clean, options(nostack, preserves_flags));
            }
            let mut cr4: u64;
            core::arch::asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack));
            if (cr4 & CR4_PCIDE) == 0 {
                cr4 |= CR4_PCIDE;
                core::arch::asm!("mov cr4, {}", in(reg) cr4, options(nomem, nostack));
            }
        }
        init_pat_wc();
    }
}

/// Allocates a deterministic non-zero 12-bit PCID (`1..=4095`) for a Ring-3 domain.
/// PCID `0` is reserved strictly for kernel/boot context.
pub fn alloc_pcid() -> u16 {
    loop {
        let cur = NEXT_PCID.load(Ordering::Acquire);
        let assigned = if cur == 0 || cur > 4095 { 1 } else { cur };
        let next = if assigned >= 4095 { 1 } else { assigned + 1 };
        if NEXT_PCID
            .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            if assigned >= 4095 {
                PCID_WRAP_COUNT.fetch_add(1, Ordering::Relaxed);
                flush_tlb_all();
            }
            return assigned;
        }
    }
}

/// Builds a `CR3` register value encoding `pml4_phys`, optional 12-bit `pcid`, and
/// bit 63 (`CR3_NO_FLUSH`) when hardware PCID is active. Safely returns pure `pml4_phys`
/// on QEMU TCG / CPUs without `CR4.PCIDE`.
#[inline(always)]
pub fn build_cr3_value(pml4_phys: u64, pcid: u16, no_flush: bool) -> u64 {
    let base = pml4_phys & ADDR_MASK;
    if base == 0 {
        return 0;
    }
    if pcid_is_active() {
        let tag = (pcid as u64) & CR3_PCID_MASK;
        let nf = if no_flush && tag != 0 {
            CR3_NO_FLUSH
        } else {
            0
        };
        base | tag | nf
    } else {
        base
    }
}

/// Loads `CR3` with optional PCID and `NO_FLUSH` tagging, falling back to full TLB flush
/// when `CR4.PCIDE` is inactive.
#[inline(always)]
pub fn switch_cr3(pml4_phys: u64, pcid: u16, no_flush: bool) {
    let target = build_cr3_value(pml4_phys, pcid, no_flush);
    if target == 0 {
        return;
    }
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        let mut cur: u64;
        core::arch::asm!("mov {}, cr3", out(reg) cur, options(nomem, nostack));
        if (cur << 1) != (target << 1) {
            core::arch::asm!("mov cr3, {}", in(reg) target, options(nostack, preserves_flags));
        }
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    let _ = target;
}

/// Returns `FLAG_WRITE_COMBINING` (PAT4) for 4 KiB PTEs if active, else `FLAG_WRITE_THROUGH`.
#[inline(always)]
pub fn write_combining_flags() -> u64 {
    if PAT_WC_ACTIVE.load(Ordering::Acquire) {
        FLAG_WRITE_COMBINING
    } else {
        FLAG_WRITE_THROUGH
    }
}

/// Returns `FLAG_PAT_2M` (bit 12, PAT4) for 2 MiB PDEs if active, else `FLAG_WRITE_THROUGH`.
#[inline(always)]
pub fn write_combining_flags_2m() -> u64 {
    if PAT_WC_ACTIVE.load(Ordering::Acquire) {
        FLAG_PAT_2M
    } else {
        FLAG_WRITE_THROUGH
    }
}

/// Returns `FLAG_PAT_1G` (bit 12, PAT4) for 1 GiB PDPTEs if active, else `FLAG_WRITE_THROUGH`.
#[inline(always)]
pub fn write_combining_flags_1g() -> u64 {
    if PAT_WC_ACTIVE.load(Ordering::Acquire) {
        FLAG_PAT_1G
    } else {
        FLAG_WRITE_THROUGH
    }
}

/// Returns `true` iff `addr` is strictly 2 MiB aligned.
#[inline(always)]
pub const fn is_2m_aligned(addr: u64) -> bool {
    (addr & HUGE_2M_OFFSET_MASK) == 0
}

/// Returns `true` iff `addr` is strictly 1 GiB aligned.
#[inline(always)]
pub const fn is_1g_aligned(addr: u64) -> bool {
    (addr & HUGE_1G_OFFSET_MASK) == 0
}

#[repr(C, align(4096))]
pub struct PageTable {
    pub entries: [u64; 512],
}

#[derive(Copy, Clone)]
pub struct AddressSpace {
    pub pml4_phys: u64,
    pub pcid: u16,
}

impl AddressSpace {
    pub const EMPTY: Self = Self {
        pml4_phys: 0,
        pcid: 0,
    };

    #[inline(always)]
    pub fn cr3_value(&self, no_flush: bool) -> u64 {
        build_cr3_value(self.pml4_phys, self.pcid, no_flush)
    }
}

#[inline(always)]
pub fn read_cr3() -> u64 {
    let cr3: u64;
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        core::arch::asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack));
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    {
        cr3 = 0;
    }
    cr3 & ADDR_MASK
}

#[inline(always)]
pub fn invlpg(vaddr: u64) {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        core::arch::asm!("invlpg [{}]", in(reg) vaddr, options(nostack, preserves_flags));
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    let _ = vaddr;
}

/// Issues `invpcid rax, oword ptr [rcx]` via raw instruction bytes so baseline
/// `x86_64-unknown-none` builds without `-C target-feature=+invpcid` still assemble cleanly.
#[cfg(all(target_arch = "x86_64", not(kani)))]
#[inline(always)]
unsafe fn exec_invpcid(kind: u64, desc: &InvpcidDescriptor) {
    unsafe {
        core::arch::asm!(
            ".byte 0x66, 0x0f, 0x38, 0x82, 0x01",
            in("rax") kind,
            in("rcx") desc as *const InvpcidDescriptor,
            options(readonly, preserves_flags)
        );
    }
}

/// Executes `INVPCID` type 0 (individual-address) for `(pcid, vaddr)` when hardware
/// supports both `PCID` and `INVPCID`; otherwise falls back to `invlpg(vaddr)`.
#[inline(always)]
pub fn invpcid_single_addr(pcid: u16, vaddr: u64) {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        if pcid_is_active() && invpcid_is_active() {
            let desc = InvpcidDescriptor {
                pcid: (pcid as u64) & CR3_PCID_MASK,
                addr: vaddr,
            };
            exec_invpcid(INVPCID_SINGLE_ADDR, &desc);
            return;
        }
    }
    let _ = pcid;
    invlpg(vaddr);
}

/// Executes `INVPCID` type 1 (single-context) for `pcid`, falling back to full `CR3`
/// reload when `INVPCID` is unavailable.
#[inline(always)]
pub fn invpcid_single_context(pcid: u16) {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        if pcid_is_active() && invpcid_is_active() {
            let desc = InvpcidDescriptor {
                pcid: (pcid as u64) & CR3_PCID_MASK,
                addr: 0,
            };
            exec_invpcid(INVPCID_SINGLE_CONTEXT, &desc);
            return;
        }
        let cr3 = read_cr3();
        core::arch::asm!("mov cr3, {}", in(reg) cr3, options(nostack, preserves_flags));
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    let _ = pcid;
}

/// Flushes all TLB contexts (using `INVPCID` type 2 when available, else `CR3` reload).
#[inline(always)]
pub fn flush_tlb_all() {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        if pcid_is_active() && invpcid_is_active() {
            let desc = InvpcidDescriptor { pcid: 0, addr: 0 };
            exec_invpcid(INVPCID_ALL_INCL_GLOBAL, &desc);
            return;
        }
        let cr3 = read_cr3();
        core::arch::asm!("mov cr3, {}", in(reg) cr3, options(nostack, preserves_flags));
    }
}

impl AddressSpace {
    pub fn kernel_active() -> Self {
        Self {
            pml4_phys: read_cr3(),
            pcid: 0,
        }
    }

    /// Creates a new Ring-3 isolated PML4 cloning only the kernel's upper-half mappings (256..512),
    /// assigned a deterministic 12-bit PCID (`1..=4095`).
    pub fn new_user_isolated() -> Option<Self> {
        let new_pml4_phys = alloc_frame()?;
        let active_pml4_phys = read_cr3();
        let hhdm = hhdm_offset();

        unsafe {
            let src = &*((hhdm + active_pml4_phys) as *const PageTable);
            let dst = &mut *((hhdm + new_pml4_phys) as *mut PageTable);
            for i in 0..256 {
                dst.entries[i] = 0;
            }
            for i in 256..512 {
                dst.entries[i] = src.entries[i];
            }
        }
        Some(Self {
            pml4_phys: new_pml4_phys,
            pcid: alloc_pcid(),
        })
    }

    /// Maps a 4 KiB virtual page to `phys` with specified x86_64 paging flags.
    pub fn map_4k(&self, virt: u64, phys: u64, flags: u64) -> Result<(), ()> {
        let hhdm = hhdm_offset();
        let pml4_idx = ((virt >> 39) & 0x1FF) as usize;
        let pdpt_idx = ((virt >> 30) & 0x1FF) as usize;
        let pd_idx = ((virt >> 21) & 0x1FF) as usize;
        let pt_idx = ((virt >> 12) & 0x1FF) as usize;

        let intermediate_flags = if (flags & FLAG_USER) != 0 {
            FLAG_PRESENT | FLAG_WRITABLE | FLAG_USER
        } else {
            FLAG_PRESENT | FLAG_WRITABLE
        };

        unsafe {
            let pml4 = &mut *((hhdm + self.pml4_phys) as *mut PageTable);
            let pdpt_phys = Self::ensure_next_table(&mut pml4.entries[pml4_idx], intermediate_flags)?;
            let pdpt = &mut *((hhdm + pdpt_phys) as *mut PageTable);
            let pd_phys = Self::ensure_next_table(&mut pdpt.entries[pdpt_idx], intermediate_flags)?;
            let pd = &mut *((hhdm + pd_phys) as *mut PageTable);
            let pt_phys = Self::ensure_next_table(&mut pd.entries[pd_idx], intermediate_flags)?;
            let pt = &mut *((hhdm + pt_phys) as *mut PageTable);
            let leaf_phys = if (flags & FLAG_USER) != 0 && (flags & FLAG_CACHE_DISABLE) == 0 {
                crate::proc::enclave_protect_phys_page(phys & ADDR_MASK)
            } else {
                phys & ADDR_MASK
            };
            pt.entries[pt_idx] = leaf_phys | flags | FLAG_PRESENT;
        }
        if self.pml4_phys == read_cr3() {
            invlpg(virt);
        } else if self.pcid != 0 {
            invpcid_single_addr(self.pcid, virt);
        }
        Ok(())
    }

    /// Maps a 2 MiB huge page (`PDE_PS = 1 << 7`) after validating strict 2 MiB alignment.
    pub fn map_2m(&self, virt: u64, phys: u64, flags: u64) -> Result<(), ()> {
        if !is_2m_aligned(virt) || !is_2m_aligned(phys) {
            return Err(());
        }
        let hhdm = hhdm_offset();
        let pml4_idx = ((virt >> 39) & 0x1FF) as usize;
        let pdpt_idx = ((virt >> 30) & 0x1FF) as usize;
        let pd_idx = ((virt >> 21) & 0x1FF) as usize;

        let intermediate_flags = if (flags & FLAG_USER) != 0 {
            FLAG_PRESENT | FLAG_WRITABLE | FLAG_USER
        } else {
            FLAG_PRESENT | FLAG_WRITABLE
        };

        // Ensure bit 7 is always `FLAG_HUGE_2M` (`PDE_PS`). Remap 4K `FLAG_PAT` if caller passed it.
        let mut eff_flags = flags | FLAG_HUGE_2M | FLAG_PRESENT;
        if (flags & FLAG_CACHE_DISABLE) == 0 && (flags & FLAG_USER) != 0 {
            let protected = crate::proc::enclave_protect_phys_page(phys & HUGE_2M_MASK);
            unsafe {
                let pml4 = &mut *((hhdm + self.pml4_phys) as *mut PageTable);
                let pdpt_phys =
                    Self::ensure_next_table(&mut pml4.entries[pml4_idx], intermediate_flags)?;
                let pdpt = &mut *((hhdm + pdpt_phys) as *mut PageTable);
                let pd_phys =
                    Self::ensure_next_table(&mut pdpt.entries[pdpt_idx], intermediate_flags)?;
                let pd = &mut *((hhdm + pd_phys) as *mut PageTable);
                pd.entries[pd_idx] = (protected & HUGE_2M_MASK) | eff_flags;
            }
        } else {
            eff_flags |= FLAG_PRESENT;
            unsafe {
                let pml4 = &mut *((hhdm + self.pml4_phys) as *mut PageTable);
                let pdpt_phys =
                    Self::ensure_next_table(&mut pml4.entries[pml4_idx], intermediate_flags)?;
                let pdpt = &mut *((hhdm + pdpt_phys) as *mut PageTable);
                let pd_phys =
                    Self::ensure_next_table(&mut pdpt.entries[pdpt_idx], intermediate_flags)?;
                let pd = &mut *((hhdm + pd_phys) as *mut PageTable);
                pd.entries[pd_idx] = (phys & HUGE_2M_MASK) | eff_flags;
            }
        }
        if self.pml4_phys == read_cr3() {
            invlpg(virt);
        } else if self.pcid != 0 {
            invpcid_single_addr(self.pcid, virt);
        }
        Ok(())
    }

    /// Maps a 1 GiB huge page (`PDPT_PS = 1 << 7`) after verifying CPUID `Page1GB` support
    /// and strict 1 GiB virtual/physical alignment.
    pub fn map_1g(&self, virt: u64, phys: u64, flags: u64) -> Result<(), ()> {
        if !page_1g_is_active() || !is_1g_aligned(virt) || !is_1g_aligned(phys) {
            return Err(());
        }
        let hhdm = hhdm_offset();
        let pml4_idx = ((virt >> 39) & 0x1FF) as usize;
        let pdpt_idx = ((virt >> 30) & 0x1FF) as usize;

        let intermediate_flags = if (flags & FLAG_USER) != 0 {
            FLAG_PRESENT | FLAG_WRITABLE | FLAG_USER
        } else {
            FLAG_PRESENT | FLAG_WRITABLE
        };

        let eff_flags = flags | FLAG_HUGE_1G | FLAG_PRESENT;
        let leaf_phys = if (flags & FLAG_CACHE_DISABLE) == 0 && (flags & FLAG_USER) != 0 {
            crate::proc::enclave_protect_phys_page(phys & HUGE_1G_MASK)
        } else {
            phys & HUGE_1G_MASK
        };

        unsafe {
            let pml4 = &mut *((hhdm + self.pml4_phys) as *mut PageTable);
            let pdpt_phys = Self::ensure_next_table(&mut pml4.entries[pml4_idx], intermediate_flags)?;
            let pdpt = &mut *((hhdm + pdpt_phys) as *mut PageTable);
            pdpt.entries[pdpt_idx] = (leaf_phys & HUGE_1G_MASK) | eff_flags;
        }
        if self.pml4_phys == read_cr3() {
            invlpg(virt);
        } else if self.pcid != 0 {
            invpcid_single_addr(self.pcid, virt);
        }
        Ok(())
    }

    /// Unmaps a single 4 KiB leaf entry, invalidating TLB / `INVPCID` for this domain.
    /// Returns the unmapped entry's raw physical base (masked) if it was present.
    pub fn unmap_4k(&self, virt: u64) -> Option<u64> {
        let hhdm = hhdm_offset();
        let pml4_idx = ((virt >> 39) & 0x1FF) as usize;
        let pdpt_idx = ((virt >> 30) & 0x1FF) as usize;
        let pd_idx = ((virt >> 21) & 0x1FF) as usize;
        let pt_idx = ((virt >> 12) & 0x1FF) as usize;

        let old_phys = unsafe {
            let pml4 = &*((hhdm + self.pml4_phys) as *const PageTable);
            let e4 = pml4.entries[pml4_idx];
            if (e4 & FLAG_PRESENT) == 0 {
                return None;
            }
            let pdpt = &*((hhdm + (e4 & ADDR_MASK)) as *const PageTable);
            let e3 = pdpt.entries[pdpt_idx];
            if (e3 & FLAG_PRESENT) == 0 || (e3 & FLAG_HUGE_1G) != 0 {
                return None;
            }
            let pd = &*((hhdm + (e3 & ADDR_MASK)) as *const PageTable);
            let e2 = pd.entries[pd_idx];
            if (e2 & FLAG_PRESENT) == 0 || (e2 & FLAG_HUGE_2M) != 0 {
                return None;
            }
            let pt = &mut *((hhdm + (e2 & ADDR_MASK)) as *mut PageTable);
            let e1 = pt.entries[pt_idx];
            if (e1 & FLAG_PRESENT) == 0 {
                return None;
            }
            pt.entries[pt_idx] = 0;
            let sev_mask = crate::proc::enclave_sev_mask();
            (e1 & ADDR_MASK) & !sev_mask
        };
        if self.pml4_phys == read_cr3() {
            invlpg(virt);
        } else if self.pcid != 0 {
            invpcid_single_addr(self.pcid, virt);
        }
        crate::arch::apic::broadcast_tlb_shootdown(self.pml4_phys, self.pcid, virt);
        Some(old_phys)
    }

    /// Unmaps a single 2 MiB PDE huge-page entry, invalidating TLB / `INVPCID`.
    pub fn unmap_2m(&self, virt: u64) -> Option<u64> {
        if !is_2m_aligned(virt) {
            return None;
        }
        let hhdm = hhdm_offset();
        let pml4_idx = ((virt >> 39) & 0x1FF) as usize;
        let pdpt_idx = ((virt >> 30) & 0x1FF) as usize;
        let pd_idx = ((virt >> 21) & 0x1FF) as usize;

        let old_phys = unsafe {
            let pml4 = &*((hhdm + self.pml4_phys) as *const PageTable);
            let e4 = pml4.entries[pml4_idx];
            if (e4 & FLAG_PRESENT) == 0 {
                return None;
            }
            let pdpt = &*((hhdm + (e4 & ADDR_MASK)) as *const PageTable);
            let e3 = pdpt.entries[pdpt_idx];
            if (e3 & FLAG_PRESENT) == 0 || (e3 & FLAG_HUGE_1G) != 0 {
                return None;
            }
            let pd = &mut *((hhdm + (e3 & ADDR_MASK)) as *mut PageTable);
            let e2 = pd.entries[pd_idx];
            if (e2 & FLAG_PRESENT) == 0 || (e2 & FLAG_HUGE_2M) == 0 {
                return None;
            }
            pd.entries[pd_idx] = 0;
            let sev_mask = crate::proc::enclave_sev_mask();
            (e2 & HUGE_2M_MASK) & !sev_mask
        };
        if self.pml4_phys == read_cr3() {
            invlpg(virt);
        } else if self.pcid != 0 {
            invpcid_single_addr(self.pcid, virt);
        }
        crate::arch::apic::broadcast_tlb_shootdown(self.pml4_phys, self.pcid, virt);
        Some(old_phys)
    }

    /// Unmaps a single 1 GiB PDPT huge-page entry, invalidating TLB / `INVPCID`.
    pub fn unmap_1g(&self, virt: u64) -> Option<u64> {
        if !is_1g_aligned(virt) {
            return None;
        }
        let hhdm = hhdm_offset();
        let pml4_idx = ((virt >> 39) & 0x1FF) as usize;
        let pdpt_idx = ((virt >> 30) & 0x1FF) as usize;

        let old_phys = unsafe {
            let pml4 = &*((hhdm + self.pml4_phys) as *const PageTable);
            let e4 = pml4.entries[pml4_idx];
            if (e4 & FLAG_PRESENT) == 0 {
                return None;
            }
            let pdpt = &mut *((hhdm + (e4 & ADDR_MASK)) as *mut PageTable);
            let e3 = pdpt.entries[pdpt_idx];
            if (e3 & FLAG_PRESENT) == 0 || (e3 & FLAG_HUGE_1G) == 0 {
                return None;
            }
            pdpt.entries[pdpt_idx] = 0;
            let sev_mask = crate::proc::enclave_sev_mask();
            (e3 & HUGE_1G_MASK) & !sev_mask
        };
        if self.pml4_phys == read_cr3() {
            invlpg(virt);
        } else if self.pcid != 0 {
            invpcid_single_addr(self.pcid, virt);
        }
        crate::arch::apic::broadcast_tlb_shootdown(self.pml4_phys, self.pcid, virt);
        Some(old_phys)
    }

    /// Maps `[virt, virt + byte_len)` -> `[phys, phys + byte_len)`, promoting all
    /// mutually 2 MiB-aligned interior chunks to `map_2m` and handling unaligned edges
    /// via `map_4k`.
    pub fn map_region_2m_or_4k(
        &self,
        virt: u64,
        phys: u64,
        byte_len: u64,
        flags_4k: u64,
        flags_2m: u64,
    ) -> Result<HugeMapStats, ()> {
        let mut stats = HugeMapStats::default();
        let mut off = 0u64;
        while off < byte_len {
            let rem = byte_len - off;
            let cur_va = virt.checked_add(off).ok_or(())?;
            let cur_pa = phys.checked_add(off).ok_or(())?;
            if rem >= HUGE_PAGE_2M && is_2m_aligned(cur_va) && is_2m_aligned(cur_pa) {
                self.map_2m(cur_va, cur_pa, flags_2m)?;
                stats.pages_2m += 1;
                off += HUGE_PAGE_2M;
            } else {
                self.map_4k(cur_va, cur_pa, flags_4k)?;
                stats.pages_4k += 1;
                off += 4096;
            }
        }
        Ok(stats)
    }

    /// Maps `[virt, virt + byte_len)` -> `[phys, phys + byte_len)`, greedily promoting
    /// mutually 1 GiB-aligned chunks (when `Page1GB` is active), then 2 MiB chunks, and
    /// falling back cleanly to 4 KiB pages on unaligned edges or QEMU TCG.
    pub fn map_region_1g_2m_or_4k(
        &self,
        virt: u64,
        phys: u64,
        byte_len: u64,
        flags_4k: u64,
        flags_2m: u64,
        flags_1g: u64,
    ) -> Result<HugeMapStats, ()> {
        let use_1g = page_1g_is_active();
        let mut stats = HugeMapStats::default();
        let mut off = 0u64;
        while off < byte_len {
            let rem = byte_len - off;
            let cur_va = virt.checked_add(off).ok_or(())?;
            let cur_pa = phys.checked_add(off).ok_or(())?;
            if use_1g && rem >= HUGE_PAGE_1G && is_1g_aligned(cur_va) && is_1g_aligned(cur_pa) {
                self.map_1g(cur_va, cur_pa, flags_1g)?;
                stats.pages_1g += 1;
                off += HUGE_PAGE_1G;
            } else if rem >= HUGE_PAGE_2M && is_2m_aligned(cur_va) && is_2m_aligned(cur_pa) {
                self.map_2m(cur_va, cur_pa, flags_2m)?;
                stats.pages_2m += 1;
                off += HUGE_PAGE_2M;
            } else {
                self.map_4k(cur_va, cur_pa, flags_4k)?;
                stats.pages_4k += 1;
                off += 4096;
            }
        }
        Ok(stats)
    }

    unsafe fn ensure_next_table(entry: &mut u64, flags: u64) -> Result<u64, ()> {
        if (*entry & FLAG_PRESENT) != 0 {
            if (flags & FLAG_USER) != 0 {
                *entry |= FLAG_USER | FLAG_WRITABLE;
            }
            return Ok(*entry & ADDR_MASK);
        }
        let frame = alloc_frame().ok_or(())?;
        *entry = (frame & ADDR_MASK) | flags | FLAG_PRESENT;
        Ok(frame)
    }

    /// Translates a virtual address inside this address space to its mapped physical address.
    pub fn translate(&self, virt: u64) -> Option<u64> {
        let hhdm = hhdm_offset();
        let pml4_idx = ((virt >> 39) & 0x1FF) as usize;
        let pdpt_idx = ((virt >> 30) & 0x1FF) as usize;
        let pd_idx = ((virt >> 21) & 0x1FF) as usize;
        let pt_idx = ((virt >> 12) & 0x1FF) as usize;

        unsafe {
            let pml4 = &*((hhdm + self.pml4_phys) as *const PageTable);
            let e4 = pml4.entries[pml4_idx];
            if (e4 & FLAG_PRESENT) == 0 {
                return None;
            }
            let pdpt = &*((hhdm + (e4 & ADDR_MASK)) as *const PageTable);
            let e3 = pdpt.entries[pdpt_idx];
            if (e3 & FLAG_PRESENT) == 0 {
                return None;
            }
            if (e3 & FLAG_HUGE_1G) != 0 {
                let sev_mask = crate::proc::enclave_sev_mask();
                return Some(((e3 & HUGE_1G_MASK) & !sev_mask) | (virt & HUGE_1G_OFFSET_MASK));
            }
            let pd = &*((hhdm + (e3 & ADDR_MASK)) as *const PageTable);
            let e2 = pd.entries[pd_idx];
            if (e2 & FLAG_PRESENT) == 0 {
                return None;
            }
            if (e2 & FLAG_HUGE_2M) != 0 {
                let sev_mask = crate::proc::enclave_sev_mask();
                return Some(((e2 & HUGE_2M_MASK) & !sev_mask) | (virt & HUGE_2M_OFFSET_MASK));
            }
            let pt = &*((hhdm + (e2 & ADDR_MASK)) as *const PageTable);
            let e1 = pt.entries[pt_idx];
            if (e1 & FLAG_PRESENT) == 0 {
                return None;
            }
            let sev_mask = crate::proc::enclave_sev_mask();
            Some(((e1 & ADDR_MASK) & !sev_mask) | (virt & 0xFFF))
        }
    }

    /// Reclaims all non-MMIO, non-borrowed physical leaf frames, intermediate page tables,
    /// and the PML4 frame itself for the lower canonical half (PML4 entries `0..256`).
    pub fn free_user_address_space(&self) {
        if self.pml4_phys == 0 {
            return;
        }
        let hhdm = hhdm_offset();
        unsafe {
            let pml4 = &*((hhdm + self.pml4_phys) as *const PageTable);
            for i4 in 0..256 {
                let e4 = pml4.entries[i4];
                if (e4 & FLAG_PRESENT) == 0 {
                    continue;
                }
                let pdpt_phys = e4 & ADDR_MASK;
                let pdpt = &*((hhdm + pdpt_phys) as *const PageTable);
                for i3 in 0..512 {
                    let e3 = pdpt.entries[i3];
                    if (e3 & FLAG_PRESENT) == 0 || (e3 & FLAG_HUGE_1G) != 0 {
                        continue;
                    }
                    let pd_phys = e3 & ADDR_MASK;
                    let pd = &*((hhdm + pd_phys) as *const PageTable);
                    for i2 in 0..512 {
                        let e2 = pd.entries[i2];
                        if (e2 & FLAG_PRESENT) == 0 || (e2 & FLAG_HUGE_2M) != 0 {
                            continue;
                        }
                        let pt_phys = e2 & ADDR_MASK;
                        let pt = &*((hhdm + pt_phys) as *const PageTable);
                        for i1 in 0..512 {
                            let e1 = pt.entries[i1];
                            if (e1 & FLAG_PRESENT) != 0
                                && (e1 & (FLAG_CACHE_DISABLE | FLAG_BORROWED)) == 0
                            {
                                let sev_mask = crate::proc::enclave_sev_mask();
                                crate::mm::frame::free_frame((e1 & ADDR_MASK) & !sev_mask);
                            }
                        }
                        crate::mm::frame::free_frame(pt_phys);
                    }
                    crate::mm::frame::free_frame(pd_phys);
                }
                crate::mm::frame::free_frame(pdpt_phys);
            }
        }
        if self.pcid != 0 {
            invpcid_single_context(self.pcid);
            crate::arch::apic::broadcast_tlb_shootdown(self.pml4_phys, self.pcid, u64::MAX);
        }
        crate::mm::frame::free_frame(self.pml4_phys);
    }
}

/// Maps or upgrades the GOP framebuffer scanout region using 2 MiB Write-Combining huge pages
/// (falling back cleanly to 4 KiB pages on unaligned leading/trailing edges).
pub fn map_gop_framebuffer_2m(fb_virt: u64, fb_phys: u64, fb_bytes: u64) -> HugeMapStats {
    if fb_bytes == 0 || !is_2m_aligned(fb_virt) || !is_2m_aligned(fb_phys) {
        return HugeMapStats::default();
    }
    let kspace = AddressSpace::kernel_active();
    let wc_4k = FLAG_PRESENT | FLAG_WRITABLE | FLAG_NO_EXECUTE | write_combining_flags();
    let wc_2m = FLAG_PRESENT | FLAG_WRITABLE | FLAG_NO_EXECUTE | FLAG_HUGE_2M | write_combining_flags_2m();
    kspace
        .map_region_2m_or_4k(fb_virt, fb_phys, fb_bytes, wc_4k, wc_2m)
        .unwrap_or_default()
}

/// Maps a large HHDM direct-map span using 2 MiB huge pages where aligned (4 KiB edges).
pub fn map_hhdm_region_2m(phys_start: u64, byte_len: u64) -> HugeMapStats {
    if byte_len == 0 {
        return HugeMapStats::default();
    }
    let hhdm = hhdm_offset();
    let virt_start = hhdm.saturating_add(phys_start);
    let kspace = AddressSpace::kernel_active();
    let flags_4k = FLAG_PRESENT | FLAG_WRITABLE | FLAG_NO_EXECUTE;
    let flags_2m = FLAG_PRESENT | FLAG_WRITABLE | FLAG_NO_EXECUTE | FLAG_HUGE_2M;
    kspace
        .map_region_2m_or_4k(virt_start, phys_start, byte_len, flags_4k, flags_2m)
        .unwrap_or_default()
}

/// Maps a large HHDM direct-map span using 1 GiB huge pages when `CPUID Page1GB` is active,
/// transparently falling back to 2 MiB huge pages and 4 KiB pages on QEMU TCG / edges.
pub fn map_hhdm_region_1g(phys_start: u64, byte_len: u64) -> HugeMapStats {
    if byte_len == 0 {
        return HugeMapStats::default();
    }
    let hhdm = hhdm_offset();
    let virt_start = hhdm.saturating_add(phys_start);
    let kspace = AddressSpace::kernel_active();
    let flags_4k = FLAG_PRESENT | FLAG_WRITABLE | FLAG_NO_EXECUTE;
    let flags_2m = FLAG_PRESENT | FLAG_WRITABLE | FLAG_NO_EXECUTE | FLAG_HUGE_2M;
    let flags_1g = FLAG_PRESENT | FLAG_WRITABLE | FLAG_NO_EXECUTE | FLAG_HUGE_1G;
    kspace
        .map_region_1g_2m_or_4k(virt_start, phys_start, byte_len, flags_4k, flags_2m, flags_1g)
        .unwrap_or_default()
}

/// Maps a large static DMA pool into the target address space using 2 MiB huge pages
/// when aligned, with automatic 4 KiB fallback for smaller/unaligned spans.
pub fn map_dma_pool_2m(
    space: &AddressSpace,
    virt: u64,
    phys: u64,
    byte_len: u64,
    user_accessible: bool,
) -> Result<HugeMapStats, ()> {
    let base = FLAG_PRESENT
        | FLAG_WRITABLE
        | FLAG_NO_EXECUTE
        | FLAG_BORROWED
        | if user_accessible { FLAG_USER } else { 0 };
    space.map_region_2m_or_4k(virt, phys, byte_len, base, base | FLAG_HUGE_2M)
}

/// Maps a large physical pool using 1 GiB -> 2 MiB -> 4 KiB automatic huge-page promotion.
pub fn map_dma_pool_1g_or_2m(
    space: &AddressSpace,
    virt: u64,
    phys: u64,
    byte_len: u64,
    user_accessible: bool,
) -> Result<HugeMapStats, ()> {
    let base = FLAG_PRESENT
        | FLAG_WRITABLE
        | FLAG_NO_EXECUTE
        | FLAG_BORROWED
        | if user_accessible { FLAG_USER } else { 0 };
    space.map_region_1g_2m_or_4k(
        virt,
        phys,
        byte_len,
        base,
        base | FLAG_HUGE_2M,
        base | FLAG_HUGE_1G,
    )
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn proof_4level_page_indices_strictly_bounded() {
        let virt: u64 = kani::any();
        let pml4_idx = ((virt >> 39) & 0x1FF) as usize;
        let pdpt_idx = ((virt >> 30) & 0x1FF) as usize;
        let pd_idx = ((virt >> 21) & 0x1FF) as usize;
        let pt_idx = ((virt >> 12) & 0x1FF) as usize;

        assert!(pml4_idx < 512);
        assert!(pdpt_idx < 512);
        assert!(pd_idx < 512);
        assert!(pt_idx < 512);
    }

    #[kani::proof]
    fn proof_ring3_canonical_never_touches_kernel_pml4_entries() {
        let user_virt: u64 = kani::any();
        kani::assume(user_virt < 0x0000_8000_0000_0000);
        let pml4_idx = ((user_virt >> 39) & 0x1FF) as usize;
        assert!(pml4_idx < 256);
    }

    #[kani::proof]
    fn proof_pte_phys_addr_mask_preserves_4k_frame() {
        let phys: u64 = kani::any();
        kani::assume((phys & 0xFFF) == 0);
        kani::assume(phys <= 0x000F_FFFF_FFFF_F000);
        let flags: u64 = FLAG_PRESENT | FLAG_WRITABLE | FLAG_USER;
        let entry = (phys & ADDR_MASK) | flags;
        assert_eq!(entry & ADDR_MASK, phys);
        assert!((entry & FLAG_PRESENT) != 0);
    }

    #[kani::proof]
    fn proof_2m_huge_page_mask_preserves_alignment() {
        let phys: u64 = kani::any();
        kani::assume((phys & HUGE_2M_OFFSET_MASK) == 0);
        kani::assume(phys <= HUGE_2M_MASK);
        let entry = (phys & HUGE_2M_MASK) | FLAG_PRESENT | FLAG_WRITABLE | FLAG_HUGE_2M;
        assert_eq!(entry & HUGE_2M_MASK, phys);
        assert!((entry & FLAG_HUGE_2M) != 0);
    }

    #[kani::proof]
    fn proof_1g_huge_page_mask_preserves_alignment() {
        let phys: u64 = kani::any();
        kani::assume((phys & HUGE_1G_OFFSET_MASK) == 0);
        kani::assume(phys <= HUGE_1G_MASK);
        let entry = (phys & HUGE_1G_MASK) | FLAG_PRESENT | FLAG_WRITABLE | FLAG_HUGE_1G;
        assert_eq!(entry & HUGE_1G_MASK, phys);
        assert!((entry & FLAG_HUGE_1G) != 0);
    }
}
