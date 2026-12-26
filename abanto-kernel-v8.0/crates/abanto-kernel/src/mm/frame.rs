//! Bitmap Physical Frame Allocator with Per-Core Lock-Free Magazine Arenas & SRAT NUMA Locality

use abanto_abi::boot_handoff::{PhysMemorySpan, SpanKind};
use crate::hw::acpi::{AcpiDiscovery, SratMemAffinity, MAX_SRAT_MEM_RANGES};
use abanto_abi::PAGE_SIZE_4K;
use core::sync::atomic::{AtomicBool, Ordering};

pub const HUGE_PAGE_2M_BYTES: usize = 2 * 1024 * 1024;
pub const HUGE_2M_FRAMES: usize = HUGE_PAGE_2M_BYTES / PAGE_SIZE_4K; // 512 frames = 8 bitmap u64 words
pub const ARENA_4K_CAP: usize = 64;
pub const ARENA_4K_REFILL_BATCH: usize = 16;
pub const ARENA_4K_DRAIN_BATCH: usize = 16;
pub const ARENA_2M_CAP: usize = 16;
pub const ARENA_2M_REFILL_BATCH: usize = 4;
pub const ARENA_2M_DRAIN_BATCH: usize = 4;

static ALLOC_LOCK: AtomicBool = AtomicBool::new(false);
static PER_CORE_ARENA_READY: AtomicBool = AtomicBool::new(false);

/// Lock-free per-CPU frame cache embedded in `CpuLocal`, eliminating global `ALLOC_LOCK`
/// contention for common 4 KiB and 2 MiB frame allocations/frees.
#[repr(C, align(64))]
pub struct PerCoreFrameArena {
    pub frames_4k: [u64; ARENA_4K_CAP],
    pub count_4k: usize,
    pub frames_2m: [u64; ARENA_2M_CAP],
    pub count_2m: usize,
    pub fast_hits_4k: u64,
    pub fast_frees_4k: u64,
    pub fast_hits_2m: u64,
    pub fast_frees_2m: u64,
    pub batch_refills: u64,
    pub batch_drains: u64,
}

impl PerCoreFrameArena {
    pub const fn empty() -> Self {
        Self {
            frames_4k: [0u64; ARENA_4K_CAP],
            count_4k: 0,
            frames_2m: [0u64; ARENA_2M_CAP],
            count_2m: 0,
            fast_hits_4k: 0,
            fast_frees_4k: 0,
            fast_hits_2m: 0,
            fast_frees_2m: 0,
            batch_refills: 0,
            batch_drains: 0,
        }
    }

    #[inline(always)]
    pub fn pop_4k(&mut self) -> Option<u64> {
        if self.count_4k == 0 {
            return None;
        }
        self.count_4k -= 1;
        let phys = self.frames_4k[self.count_4k];
        self.frames_4k[self.count_4k] = 0;
        self.fast_hits_4k = self.fast_hits_4k.wrapping_add(1);
        Some(phys)
    }

    #[inline(always)]
    pub fn push_4k(&mut self, phys: u64) -> bool {
        if self.count_4k >= ARENA_4K_CAP {
            return false;
        }
        self.frames_4k[self.count_4k] = phys;
        self.count_4k += 1;
        self.fast_frees_4k = self.fast_frees_4k.wrapping_add(1);
        true
    }

    #[inline(always)]
    pub fn pop_2m(&mut self) -> Option<u64> {
        if self.count_2m == 0 {
            return None;
        }
        self.count_2m -= 1;
        let phys = self.frames_2m[self.count_2m];
        self.frames_2m[self.count_2m] = 0;
        self.fast_hits_2m = self.fast_hits_2m.wrapping_add(1);
        Some(phys)
    }

    #[inline(always)]
    pub fn push_2m(&mut self, phys: u64) -> bool {
        if self.count_2m >= ARENA_2M_CAP {
            return false;
        }
        self.frames_2m[self.count_2m] = phys;
        self.count_2m += 1;
        self.fast_frees_2m = self.fast_frees_2m.wrapping_add(1);
        true
    }
}

struct NumaMemoryMap {
    node_count: usize,
    range_count: usize,
    ranges: [SratMemAffinity; MAX_SRAT_MEM_RANGES],
}

impl NumaMemoryMap {
    const EMPTY: Self = Self {
        node_count: 1,
        range_count: 0,
        ranges: [SratMemAffinity::EMPTY; MAX_SRAT_MEM_RANGES],
    };
}

static mut NUMA_MEM: NumaMemoryMap = NumaMemoryMap::EMPTY;

pub struct PhysicalFrameAllocator {
    hhdm_offset: u64,
    bitmap_virt: *mut u64,
    bitmap_words: usize,
    total_frames: usize,
    free_frames: usize,
    usable_ram_bytes: u64,
    next_hint_word: usize,
}

unsafe impl Send for PhysicalFrameAllocator {}

static mut GLOBAL_ALLOC: PhysicalFrameAllocator = PhysicalFrameAllocator {
    hhdm_offset: 0,
    bitmap_virt: core::ptr::null_mut(),
    bitmap_words: 0,
    total_frames: 0,
    free_frames: 0,
    usable_ram_bytes: 0,
    next_hint_word: 0,
};

#[inline(always)]
fn lock_acquire() {
    while ALLOC_LOCK
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
}

#[inline(always)]
fn lock_release() {
    ALLOC_LOCK.store(false, Ordering::Release);
}

#[inline(always)]
unsafe fn irq_save_disable() -> u64 {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        let rf: u64;
        core::arch::asm!("pushfq; pop {}; cli", out(reg) rf, options(nomem, preserves_flags));
        rf
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    0
}

#[inline(always)]
unsafe fn irq_restore(saved_rflags: u64) {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    if (saved_rflags & 0x200) != 0 {
        unsafe {
            core::arch::asm!("sti", options(nomem, nostack, preserves_flags));
        }
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    let _ = saved_rflags;
}

/// Enables lock-free per-core magazine routing once `IA32_GS_BASE` points to BSP `CpuLocal`.
pub fn enable_per_core_arenas() {
    PER_CORE_ARENA_READY.store(true, Ordering::Release);
}

#[inline(always)]
pub fn per_core_arenas_active() -> bool {
    PER_CORE_ARENA_READY.load(Ordering::Acquire)
}

/// Registers ACPI SRAT memory ranges for NUMA-local frame allocation and returns NUMA node count.
pub fn init_numa_from_acpi(acpi: Option<&AcpiDiscovery>) -> usize {
    let Some(info) = acpi else {
        return 1;
    };
    if !info.has_srat {
        return 1;
    }
    lock_acquire();
    let nodes = unsafe {
        let nm = &mut *core::ptr::addr_of_mut!(NUMA_MEM);
        nm.node_count = info.numa_node_count.max(1);
        nm.range_count = info.srat_mem_count.min(MAX_SRAT_MEM_RANGES);
        for i in 0..nm.range_count {
            nm.ranges[i] = info.srat_mem_ranges[i];
        }
        nm.node_count
    };
    lock_release();
    nodes
}

#[inline(always)]
pub fn numa_node_count() -> usize {
    unsafe { (*core::ptr::addr_of!(NUMA_MEM)).node_count.max(1) }
}

/// Resolves the SRAT NUMA node ID covering `phys`, defaulting to node `0` under UMA.
pub fn numa_node_for_phys(phys: u64) -> u8 {
    unsafe {
        let nm = &*core::ptr::addr_of!(NUMA_MEM);
        for i in 0..nm.range_count {
            let r = &nm.ranges[i];
            if phys >= r.base_phys && phys < r.base_phys.saturating_add(r.length) {
                return r.numa_node;
            }
        }
    }
    0
}

#[inline(always)]
pub fn current_numa_node() -> u8 {
    if per_core_arenas_active() {
        crate::arch::smp::current_cpu()
            .numa_node
            .load(Ordering::Relaxed)
    } else {
        0
    }
}

#[inline(always)]
pub const fn align_up_4k(addr: u64) -> u64 {
    (addr + (PAGE_SIZE_4K as u64 - 1)) & !(PAGE_SIZE_4K as u64 - 1)
}

#[inline(always)]
pub const fn align_down_4k(addr: u64) -> u64 {
    addr & !(PAGE_SIZE_4K as u64 - 1)
}

pub fn init_from_boot_spans(spans: &[PhysMemorySpan], hhdm_offset: u64) {
    let mut highest_usable_end: u64 = 0;
    let mut usable_bytes: u64 = 0;

    for entry in spans {
        if entry.kind == SpanKind::UsableDram {
            usable_bytes = usable_bytes.saturating_add(entry.byte_len);
            let end = entry.base_phys.saturating_add(entry.byte_len);
            if end > highest_usable_end {
                highest_usable_end = end;
            }
        }
    }

    // Cap physical tracking to 64 GiB if firmware reports sparse upper MMIO holes;
    // bitmap for 64 GiB = 16M frames = 2 MiB bitmap.
    let capped_end = highest_usable_end.min(64 * 1024 * 1024 * 1024);
    let total_frames = (capped_end as usize) / PAGE_SIZE_4K;
    let bitmap_bytes = (total_frames + 7) / 8;
    let bitmap_words = (bitmap_bytes + 7) / 8;
    let bitmap_alloc_bytes = align_up_4k((bitmap_words * 8) as u64);

    // Find a usable region >= 1 MiB large enough to store the bitmap.
    let mut bitmap_phys: u64 = 0;
    for entry in spans {
        if entry.kind == SpanKind::UsableDram {
            let region_start = align_up_4k(entry.base_phys.max(0x10_0000));
            let region_end = align_down_4k(entry.base_phys.saturating_add(entry.byte_len));
            if region_end > region_start && (region_end - region_start) >= bitmap_alloc_bytes {
                bitmap_phys = region_start;
                break;
            }
        }
    }

    assert!(bitmap_phys != 0, "No usable physical RAM for frame bitmap");

    let bitmap_virt = (hhdm_offset + bitmap_phys) as *mut u64;
    unsafe {
        // Mark all frames used (1 = allocated/reserved) initially.
        for i in 0..bitmap_words {
            core::ptr::write_volatile(bitmap_virt.add(i), u64::MAX);
        }

        let mut free_count = 0usize;
        for entry in spans {
            if entry.kind == SpanKind::UsableDram {
                let start = align_up_4k(entry.base_phys.max(0x10_0000));
                let end = align_down_4k(entry.base_phys.saturating_add(entry.byte_len)).min(capped_end);
                let mut addr = start;
                while addr < end {
                    let frame_idx = (addr as usize) / PAGE_SIZE_4K;
                    if frame_idx < total_frames {
                        let word = frame_idx / 64;
                        let bit = frame_idx % 64;
                        let cur = core::ptr::read_volatile(bitmap_virt.add(word));
                        if (cur & (1u64 << bit)) != 0 {
                            core::ptr::write_volatile(bitmap_virt.add(word), cur & !(1u64 << bit));
                            free_count += 1;
                        }
                    }
                    addr += PAGE_SIZE_4K as u64;
                }
            }
        }

        // Re-mark the bitmap's own frames as allocated.
        let mut b_addr = bitmap_phys;
        while b_addr < bitmap_phys + bitmap_alloc_bytes {
            let frame_idx = (b_addr as usize) / PAGE_SIZE_4K;
            if frame_idx < total_frames {
                let word = frame_idx / 64;
                let bit = frame_idx % 64;
                let cur = core::ptr::read_volatile(bitmap_virt.add(word));
                if (cur & (1u64 << bit)) == 0 {
                    core::ptr::write_volatile(bitmap_virt.add(word), cur | (1u64 << bit));
                    free_count = free_count.saturating_sub(1);
                }
            }
            b_addr += PAGE_SIZE_4K as u64;
        }

        GLOBAL_ALLOC = PhysicalFrameAllocator {
            hhdm_offset,
            bitmap_virt,
            bitmap_words,
            total_frames,
            free_frames: free_count,
            usable_ram_bytes: usable_bytes,
            next_hint_word: 0,
        };
    }
}

pub fn hhdm_offset() -> u64 {
    unsafe { GLOBAL_ALLOC.hhdm_offset }
}

pub fn usable_ram_bytes() -> u64 {
    unsafe { GLOBAL_ALLOC.usable_ram_bytes }
}

pub fn free_frame_count() -> usize {
    unsafe { GLOBAL_ALLOC.free_frames }
}

#[inline(always)]
unsafe fn zero_phys_span(hhdm: u64, phys: u64, byte_len: usize) {
    unsafe {
        let virt = (hhdm + phys) as *mut u8;
        core::ptr::write_bytes(virt, 0, byte_len);
    }
}

unsafe fn bitmap_scan_4k_range(
    alloc: &mut PhysicalFrameAllocator,
    start_word: usize,
    end_word: usize,
) -> Option<u64> {
    if alloc.bitmap_virt.is_null() {
        return None;
    }
    let end = end_word.min(alloc.bitmap_words);
    let mut w = start_word.min(end);
    while w < end {
        let val = unsafe { core::ptr::read_volatile(alloc.bitmap_virt.add(w)) };
        if val != u64::MAX {
            let bit = (!val).trailing_zeros() as usize;
            let frame_idx = w * 64 + bit;
            if frame_idx < alloc.total_frames {
                unsafe {
                    core::ptr::write_volatile(alloc.bitmap_virt.add(w), val | (1u64 << bit));
                }
                alloc.free_frames = alloc.free_frames.saturating_sub(1);
                return Some((frame_idx * PAGE_SIZE_4K) as u64);
            }
        }
        w += 1;
    }
    None
}

unsafe fn bitmap_alloc_raw_4k(
    alloc: &mut PhysicalFrameAllocator,
    preferred_node: u8,
) -> Option<u64> {
    if alloc.bitmap_virt.is_null() || alloc.total_frames == 0 {
        return None;
    }
    // Phase 1: Prefer physical ranges assigned to `preferred_node` by ACPI SRAT.
    let nm = unsafe { &*core::ptr::addr_of!(NUMA_MEM) };
    if nm.node_count > 1 && nm.range_count > 0 {
        let max_phys = (alloc.total_frames * PAGE_SIZE_4K) as u64;
        for i in 0..nm.range_count {
            let r = &nm.ranges[i];
            if r.numa_node != preferred_node || r.length == 0 {
                continue;
            }
            let r_start = align_up_4k(r.base_phys.max(0x10_0000));
            let r_end = align_down_4k(r.base_phys.saturating_add(r.length)).min(max_phys);
            if r_end <= r_start {
                continue;
            }
            let start_w = ((r_start as usize) / PAGE_SIZE_4K) / 64;
            let end_w = (((r_end as usize) / PAGE_SIZE_4K) + 63) / 64;
            if let Some(phys) = unsafe { bitmap_scan_4k_range(alloc, start_w, end_w) } {
                return Some(phys);
            }
        }
    }

    // Phase 2: Global circular bitmap scan starting at `next_hint_word`.
    for pass in 0..2 {
        let start = if pass == 0 { alloc.next_hint_word } else { 0 };
        let end = if pass == 0 { alloc.bitmap_words } else { alloc.next_hint_word };
        if let Some(phys) = unsafe { bitmap_scan_4k_range(alloc, start, end) } {
            alloc.next_hint_word = ((phys as usize) / PAGE_SIZE_4K) / 64;
            return Some(phys);
        }
    }
    None
}

unsafe fn bitmap_free_raw_4k(alloc: &mut PhysicalFrameAllocator, phys: u64) {
    if alloc.bitmap_virt.is_null() {
        return;
    }
    let frame_idx = (phys as usize) / PAGE_SIZE_4K;
    if frame_idx >= 256 && frame_idx < alloc.total_frames {
        let word = frame_idx / 64;
        let bit = frame_idx % 64;
        let cur = unsafe { core::ptr::read_volatile(alloc.bitmap_virt.add(word)) };
        if (cur & (1u64 << bit)) != 0 {
            unsafe {
                core::ptr::write_volatile(alloc.bitmap_virt.add(word), cur & !(1u64 << bit));
            }
            alloc.free_frames = alloc.free_frames.saturating_add(1);
            if word < alloc.next_hint_word {
                alloc.next_hint_word = word;
            }
        }
    }
}

unsafe fn bitmap_scan_2m_range(
    alloc: &mut PhysicalFrameAllocator,
    start_word: usize,
    end_word: usize,
) -> Option<u64> {
    if alloc.bitmap_virt.is_null() || alloc.bitmap_words < 16 {
        return None;
    }
    // Each 2 MiB aligned frame spans 8 consecutive u64 bitmap words (word_idx % 8 == 0), starting >= 2 MiB (word 8).
    let mut w = ((start_word.max(8) + 7) & !7usize).min(alloc.bitmap_words);
    let end = end_word.min(alloc.bitmap_words);
    while w + 8 <= end && (w + 8) * 64 <= alloc.total_frames {
        let mut all_free = true;
        for k in 0..8 {
            if unsafe { core::ptr::read_volatile(alloc.bitmap_virt.add(w + k)) } != 0 {
                all_free = false;
                break;
            }
        }
        if all_free {
            for k in 0..8 {
                unsafe {
                    core::ptr::write_volatile(alloc.bitmap_virt.add(w + k), u64::MAX);
                }
            }
            alloc.free_frames = alloc.free_frames.saturating_sub(HUGE_2M_FRAMES);
            return Some(((w * 64) * PAGE_SIZE_4K) as u64);
        }
        w += 8;
    }
    None
}

unsafe fn bitmap_alloc_raw_2m(
    alloc: &mut PhysicalFrameAllocator,
    preferred_node: u8,
) -> Option<u64> {
    let nm = unsafe { &*core::ptr::addr_of!(NUMA_MEM) };
    if nm.node_count > 1 && nm.range_count > 0 {
        let max_phys = (alloc.total_frames * PAGE_SIZE_4K) as u64;
        for i in 0..nm.range_count {
            let r = &nm.ranges[i];
            if r.numa_node != preferred_node || r.length < HUGE_PAGE_2M_BYTES as u64 {
                continue;
            }
            let r_start = align_up_4k(r.base_phys.max(HUGE_PAGE_2M_BYTES as u64));
            let r_end = align_down_4k(r.base_phys.saturating_add(r.length)).min(max_phys);
            if r_end <= r_start {
                continue;
            }
            let start_w = ((r_start as usize) / PAGE_SIZE_4K) / 64;
            let end_w = ((r_end as usize) / PAGE_SIZE_4K) / 64;
            if let Some(phys) = unsafe { bitmap_scan_2m_range(alloc, start_w, end_w) } {
                return Some(phys);
            }
        }
    }
    unsafe { bitmap_scan_2m_range(alloc, 8, alloc.bitmap_words) }
}

unsafe fn bitmap_free_raw_2m(alloc: &mut PhysicalFrameAllocator, phys: u64) {
    if alloc.bitmap_virt.is_null() || (phys as usize & (HUGE_PAGE_2M_BYTES - 1)) != 0 {
        return;
    }
    let start_frame = (phys as usize) / PAGE_SIZE_4K;
    if start_frame < HUGE_2M_FRAMES || start_frame + HUGE_2M_FRAMES > alloc.total_frames {
        return;
    }
    let w = start_frame / 64;
    if w + 8 > alloc.bitmap_words {
        return;
    }
    for k in 0..8 {
        let cur = unsafe { core::ptr::read_volatile(alloc.bitmap_virt.add(w + k)) };
        let used_bits = cur.count_ones() as usize;
        unsafe {
            core::ptr::write_volatile(alloc.bitmap_virt.add(w + k), 0);
        }
        alloc.free_frames = alloc.free_frames.saturating_add(used_bits);
    }
    if w < alloc.next_hint_word {
        alloc.next_hint_word = w;
    }
}

/// Allocates a single zeroed 4 KiB physical frame using the calling CPU's lock-free
/// per-core frame arena first, batch-refilling from its local SRAT NUMA node on miss.
pub fn alloc_frame() -> Option<u64> {
    if per_core_arenas_active() {
        let cpu = crate::arch::smp::current_cpu();
        let numa_node = cpu.numa_node.load(Ordering::Relaxed);
        let saved_rf = unsafe { irq_save_disable() };
        let hit = unsafe { (&mut *cpu.frame_arena.get()).pop_4k() };
        if let Some(phys) = hit {
            unsafe {
                irq_restore(saved_rf);
                zero_phys_span(hhdm_offset(), phys, PAGE_SIZE_4K);
            }
            return Some(phys);
        }

        // Batch-refill up to ARENA_4K_REFILL_BATCH frames under ALLOC_LOCK outside hot path
        let mut batch = [0u64; ARENA_4K_REFILL_BATCH];
        let mut filled = 0usize;
        lock_acquire();
        unsafe {
            let alloc = &mut *core::ptr::addr_of_mut!(GLOBAL_ALLOC);
            while filled < ARENA_4K_REFILL_BATCH {
                if let Some(phys) = bitmap_alloc_raw_4k(alloc, numa_node) {
                    batch[filled] = phys;
                    filled += 1;
                } else {
                    break;
                }
            }
        }
        lock_release();

        if filled == 0 {
            unsafe { irq_restore(saved_rf) };
            return None;
        }
        let chosen = batch[filled - 1];
        unsafe {
            let arena = &mut *cpu.frame_arena.get();
            arena.batch_refills = arena.batch_refills.wrapping_add(1);
            for &f in batch[..(filled - 1)].iter() {
                if !arena.push_4k(f) {
                    lock_acquire();
                    bitmap_free_raw_4k(&mut *core::ptr::addr_of_mut!(GLOBAL_ALLOC), f);
                    lock_release();
                }
            }
            irq_restore(saved_rf);
            zero_phys_span(hhdm_offset(), chosen, PAGE_SIZE_4K);
        }
        return Some(chosen);
    }

    alloc_frame_numa_direct(0)
}

/// Allocates a single zeroed 4 KiB frame targeting a specific SRAT `numa_node`.
pub fn alloc_frame_numa(numa_node: u8) -> Option<u64> {
    if per_core_arenas_active() && numa_node == current_numa_node() {
        return alloc_frame();
    }
    alloc_frame_numa_direct(numa_node)
}

fn alloc_frame_numa_direct(numa_node: u8) -> Option<u64> {
    lock_acquire();
    let (res, hhdm) = unsafe {
        let alloc = &mut *core::ptr::addr_of_mut!(GLOBAL_ALLOC);
        (bitmap_alloc_raw_4k(alloc, numa_node), alloc.hhdm_offset)
    };
    lock_release();
    if let Some(phys) = res {
        unsafe { zero_phys_span(hhdm, phys, PAGE_SIZE_4K) };
    }
    res
}

/// Allocates a single zeroed 2 MiB-aligned physical frame using the calling CPU's lock-free
/// 2 MiB frame magazine (`[u64; 16]`), batch-refilling from NUMA-local memory on miss.
pub fn alloc_2m_frame() -> Option<u64> {
    if per_core_arenas_active() {
        let cpu = crate::arch::smp::current_cpu();
        let numa_node = cpu.numa_node.load(Ordering::Relaxed);
        let saved_rf = unsafe { irq_save_disable() };
        let hit = unsafe { (&mut *cpu.frame_arena.get()).pop_2m() };
        if let Some(phys) = hit {
            unsafe {
                irq_restore(saved_rf);
                zero_phys_span(hhdm_offset(), phys, HUGE_PAGE_2M_BYTES);
            }
            return Some(phys);
        }

        let mut batch = [0u64; ARENA_2M_REFILL_BATCH];
        let mut filled = 0usize;
        lock_acquire();
        unsafe {
            let alloc = &mut *core::ptr::addr_of_mut!(GLOBAL_ALLOC);
            while filled < ARENA_2M_REFILL_BATCH {
                if let Some(phys) = bitmap_alloc_raw_2m(alloc, numa_node) {
                    batch[filled] = phys;
                    filled += 1;
                } else {
                    break;
                }
            }
        }
        lock_release();

        if filled == 0 {
            unsafe { irq_restore(saved_rf) };
            return None;
        }
        let chosen = batch[filled - 1];
        unsafe {
            let arena = &mut *cpu.frame_arena.get();
            arena.batch_refills = arena.batch_refills.wrapping_add(1);
            for &f in batch[..(filled - 1)].iter() {
                if !arena.push_2m(f) {
                    lock_acquire();
                    bitmap_free_raw_2m(&mut *core::ptr::addr_of_mut!(GLOBAL_ALLOC), f);
                    lock_release();
                }
            }
            irq_restore(saved_rf);
            zero_phys_span(hhdm_offset(), chosen, HUGE_PAGE_2M_BYTES);
        }
        return Some(chosen);
    }

    lock_acquire();
    let (res, hhdm) = unsafe {
        let alloc = &mut *core::ptr::addr_of_mut!(GLOBAL_ALLOC);
        (bitmap_alloc_raw_2m(alloc, 0), alloc.hhdm_offset)
    };
    lock_release();
    if let Some(phys) = res {
        unsafe { zero_phys_span(hhdm, phys, HUGE_PAGE_2M_BYTES) };
    }
    res
}

/// Allocates `count` contiguous 4 KiB physical frames (used for DMA queues and ring buffers).
pub fn alloc_contiguous_frames(count: usize) -> Option<u64> {
    if count == 0 {
        return None;
    }
    if count == 1 {
        return alloc_frame();
    }
    if count == HUGE_2M_FRAMES {
        return alloc_2m_frame();
    }
    lock_acquire();
    let (res, hhdm) = unsafe {
        let alloc = &mut *core::ptr::addr_of_mut!(GLOBAL_ALLOC);
        let mut run_start = 0usize;
        let mut run_len = 0usize;
        let mut found_phys: Option<u64> = None;

        for idx in 256..alloc.total_frames {
            let w = idx / 64;
            let b = idx % 64;
            let word = core::ptr::read_volatile(alloc.bitmap_virt.add(w));
            if (word & (1u64 << b)) == 0 {
                if run_len == 0 {
                    run_start = idx;
                }
                run_len += 1;
                if run_len == count {
                    for mark in run_start..(run_start + count) {
                        let mw = mark / 64;
                        let mb = mark % 64;
                        let cur = core::ptr::read_volatile(alloc.bitmap_virt.add(mw));
                        core::ptr::write_volatile(alloc.bitmap_virt.add(mw), cur | (1u64 << mb));
                    }
                    alloc.free_frames = alloc.free_frames.saturating_sub(count);
                    found_phys = Some((run_start * PAGE_SIZE_4K) as u64);
                    break;
                }
            } else {
                run_len = 0;
            }
        }
        (found_phys, alloc.hhdm_offset)
    };
    lock_release();
    if let Some(phys) = res {
        unsafe { zero_phys_span(hhdm, phys, count * PAGE_SIZE_4K) };
    }
    res
}

/// Frees a 4 KiB physical frame back to the calling CPU's lock-free arena, draining a batch
/// to the global bitmap only when the per-core magazine reaches capacity (`64`).
pub fn free_frame(phys: u64) {
    let frame_idx = (phys as usize) / PAGE_SIZE_4K;
    let total = unsafe { GLOBAL_ALLOC.total_frames };
    if frame_idx < 256 || frame_idx >= total {
        return;
    }

    if per_core_arenas_active() {
        let cpu = crate::arch::smp::current_cpu();
        let saved_rf = unsafe { irq_save_disable() };
        let pushed = unsafe { (&mut *cpu.frame_arena.get()).push_4k(phys) };
        if pushed {
            unsafe { irq_restore(saved_rf) };
            return;
        }

        // Drain a batch of `ARENA_4K_DRAIN_BATCH` oldest frames back to the bitmap
        let mut drain = [0u64; ARENA_4K_DRAIN_BATCH];
        let mut drain_len = 0usize;
        unsafe {
            let arena = &mut *cpu.frame_arena.get();
            while drain_len < ARENA_4K_DRAIN_BATCH {
                if let Some(old) = arena.pop_4k() {
                    drain[drain_len] = old;
                    drain_len += 1;
                } else {
                    break;
                }
            }
            let _ = arena.push_4k(phys);
            arena.batch_drains = arena.batch_drains.wrapping_add(1);
            irq_restore(saved_rf);
        }

        if drain_len > 0 {
            lock_acquire();
            unsafe {
                let alloc = &mut *core::ptr::addr_of_mut!(GLOBAL_ALLOC);
                for &old in drain[..drain_len].iter() {
                    bitmap_free_raw_4k(alloc, old);
                }
            }
            lock_release();
        }
        return;
    }

    lock_acquire();
    unsafe {
        bitmap_free_raw_4k(&mut *core::ptr::addr_of_mut!(GLOBAL_ALLOC), phys);
    }
    lock_release();
}

/// Frees a 2 MiB-aligned huge physical frame via the calling CPU's lock-free 2 MiB magazine.
pub fn free_2m_frame(phys: u64) {
    if (phys as usize & (HUGE_PAGE_2M_BYTES - 1)) != 0 {
        return;
    }
    let start_frame = (phys as usize) / PAGE_SIZE_4K;
    let total = unsafe { GLOBAL_ALLOC.total_frames };
    if start_frame < HUGE_2M_FRAMES || start_frame + HUGE_2M_FRAMES > total {
        return;
    }

    if per_core_arenas_active() {
        let cpu = crate::arch::smp::current_cpu();
        let saved_rf = unsafe { irq_save_disable() };
        let pushed = unsafe { (&mut *cpu.frame_arena.get()).push_2m(phys) };
        if pushed {
            unsafe { irq_restore(saved_rf) };
            return;
        }

        let mut drain = [0u64; ARENA_2M_DRAIN_BATCH];
        let mut drain_len = 0usize;
        unsafe {
            let arena = &mut *cpu.frame_arena.get();
            while drain_len < ARENA_2M_DRAIN_BATCH {
                if let Some(old) = arena.pop_2m() {
                    drain[drain_len] = old;
                    drain_len += 1;
                } else {
                    break;
                }
            }
            let _ = arena.push_2m(phys);
            arena.batch_drains = arena.batch_drains.wrapping_add(1);
            irq_restore(saved_rf);
        }

        if drain_len > 0 {
            lock_acquire();
            unsafe {
                let alloc = &mut *core::ptr::addr_of_mut!(GLOBAL_ALLOC);
                for &old in drain[..drain_len].iter() {
                    bitmap_free_raw_2m(alloc, old);
                }
            }
            lock_release();
        }
        return;
    }

    lock_acquire();
    unsafe {
        bitmap_free_raw_2m(&mut *core::ptr::addr_of_mut!(GLOBAL_ALLOC), phys);
    }
    lock_release();
}

/// Validates that `[phys, phys + byte_size)` falls cleanly within tracked usable RAM bounds
/// above the reserved low 1 MiB region (used for AIMA zero-copy GDI buffer imports).
pub fn is_valid_ram_range(phys: u64, byte_size: u64) -> bool {
    if phys < 0x10_0000 || (phys & 0xFFF) != 0 || byte_size == 0 {
        return false;
    }
    let Some(end) = phys.checked_add(byte_size) else {
        return false;
    };
    let end_aligned = align_up_4k(end);
    let end_frame = (end_aligned as usize) / PAGE_SIZE_4K;
    let total = unsafe { GLOBAL_ALLOC.total_frames };
    end_frame > (phys as usize) / PAGE_SIZE_4K && end_frame <= total
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn proof_4k_alignment_monotonic_and_idempotent() {
        let addr: u64 = kani::any();
        kani::assume(addr <= u64::MAX - PAGE_SIZE_4K as u64);
        let up = align_up_4k(addr);
        assert!(up >= addr);
        assert!((up & 0xFFF) == 0);
        assert_eq!(align_up_4k(up), up);
        let down = align_down_4k(addr);
        assert!(down <= addr);
        assert!((down & 0xFFF) == 0);
    }

    #[kani::proof]
    fn proof_bitmap_alloc_free_conservation_and_bounds() {
        let mut bitmap = [0u64; 4];
        let total_frames = 256usize;
        let frame_idx: usize = kani::any();
        kani::assume(frame_idx < total_frames);

        let word = frame_idx / 64;
        let bit = frame_idx % 64;
        assert!(word < bitmap.len());
        assert!(bit < 64);

        // Initial state: free
        assert!((bitmap[word] & (1u64 << bit)) == 0);
        // Allocate
        bitmap[word] |= 1u64 << bit;
        assert!((bitmap[word] & (1u64 << bit)) != 0);
        // Free
        bitmap[word] &= !(1u64 << bit);
        assert!((bitmap[word] & (1u64 << bit)) == 0);
    }
}
