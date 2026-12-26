//! External Driver C ABI (`crates/abanto-sdk/src/drv_c_abi.rs`, `#![no_std]`, Zero-Heap)
//!
//! Exports a stable `extern "C"` host-service boundary matching `include/abanto_drv.h`
//! so independent C, C++, and Rust hardware drivers can build into standalone `.adm`
//! (`ADM8` v2) binaries with **strict zero-heap** guarantees.
//!
//! All DMA allocations are carved sequentially out of a fixed 64 KiB page-aligned
//! static `.bss` pool (`DRV_STATIC_DMA_POOL`), never calling a heap allocator.

use abanto_abi::capability::{CapabilityKind, CapabilityToken};
use abanto_abi::module_lifecycle::{DriverContext, ADM_MMIO_VA, PKG_KIND_ADM};
use abanto_abi::sovereign_call::{ab_console_write, ab_ipc_send, ab_yield, KernelVerdict};
use abanto_abi::ABANTO_ABI_MAGIC;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use crate::{register_service, SdkError, SERVICE_NAME_MAX};

/// Static zero-heap DMA pool size (64 KiB, 4 KiB page-aligned).
pub const DRV_STATIC_DMA_BYTES: usize = 64 * 1024;

/// Maximum bytes accepted per `abanto_drv_log` call.
pub const DRV_MAX_LOG_BYTES: usize = 256;

/// Maximum bytes accepted per `abanto_drv_ipc_reply` call.
pub const DRV_MAX_IPC_BYTES: usize = 1024;

/// Log severity levels matching `ABANTO_DRV_LOG_*` in `abanto_drv.h`.
pub const ABANTO_DRV_LOG_INFO: u32 = 0;
pub const ABANTO_DRV_LOG_WARN: u32 = 1;
pub const ABANTO_DRV_LOG_ERROR: u32 = 2;
pub const ABANTO_DRV_LOG_DEBUG: u32 = 3;

/// Maximum concurrent BAR registrations tracked in static `.bss`.
const MAX_PCI_BARS: usize = 6;

#[repr(C, align(4096))]
struct AlignedDmaPool {
    bytes: [u8; DRV_STATIC_DMA_BYTES],
}

#[derive(Copy, Clone)]
struct DrvHostState {
    bound: bool,
    module_id: u16,
    driver_rev: u16,
    irq_line: u8,
    mmio_phys: u64,
    dma_phys: u64,
    dma_bytes: u64,
    pci_bar4: u64,
    mmio_cap: CapabilityToken,
    dma_cap: CapabilityToken,
    irq_cap: CapabilityToken,
    console_cap: CapabilityToken,
    mapped_bars: [u64; MAX_PCI_BARS],
}

impl DrvHostState {
    const EMPTY: Self = Self {
        bound: false,
        module_id: 0,
        driver_rev: 1,
        irq_line: 0xFF,
        mmio_phys: 0,
        dma_phys: 0,
        dma_bytes: 0,
        pci_bar4: 0,
        mmio_cap: CapabilityToken::EMPTY,
        dma_cap: CapabilityToken::EMPTY,
        irq_cap: CapabilityToken::EMPTY,
        console_cap: CapabilityToken::EMPTY,
        mapped_bars: [0; MAX_PCI_BARS],
    };
}

static mut DRV_HOST_STATE: DrvHostState = DrvHostState::EMPTY;
static mut DRV_STATIC_DMA_POOL: AlignedDmaPool = AlignedDmaPool {
    bytes: [0; DRV_STATIC_DMA_BYTES],
};
static DRV_DMA_CURSOR: AtomicUsize = AtomicUsize::new(0);
static DRV_IRQ_ACK_COUNT: AtomicU64 = AtomicU64::new(0);

/// Optional host-installed IRQ acknowledgement callback (for hardware APIC/PIC integration).
pub type DrvIrqAckHookFn = extern "C" fn(irq_line: u8, irq_cap: u64) -> i32;
static mut DRV_IRQ_ACK_HOOK: Option<DrvIrqAckHookFn> = None;

/// Installs an optional IRQ acknowledgement hook provided by the hosting OS/driver runner.
pub fn bind_drv_irq_ack_hook(hook: Option<DrvIrqAckHookFn>) {
    unsafe {
        *core::ptr::addr_of_mut!(DRV_IRQ_ACK_HOOK) = hook;
    }
}

/// Resets the static zero-heap DMA bump cursor (used on clean `module_unload`).
pub fn abanto_drv_reset_static_dma() {
    DRV_DMA_CURSOR.store(0, Ordering::Release);
}

/// Returns the total number of acknowledged IRQs emitted via `abanto_drv_ack_irq`.
pub fn abanto_drv_irq_ack_count() -> u64 {
    DRV_IRQ_ACK_COUNT.load(Ordering::Acquire)
}

/// Binds raw capability tokens and hardware metadata for freestanding C/C++ drivers.
pub fn abanto_drv_bind_caps(
    module_id: u16,
    driver_rev: u16,
    irq_line: u8,
    mmio_phys: u64,
    dma_phys: u64,
    dma_bytes: u64,
    pci_bar4: u64,
    mmio_cap: CapabilityToken,
    dma_cap: CapabilityToken,
    irq_cap: CapabilityToken,
    console_cap: CapabilityToken,
) -> i32 {
    unsafe {
        let st = &mut *core::ptr::addr_of_mut!(DRV_HOST_STATE);
        *st = DrvHostState {
            bound: true,
            module_id,
            driver_rev,
            irq_line,
            mmio_phys,
            dma_phys,
            dma_bytes,
            pci_bar4,
            mmio_cap,
            dma_cap,
            irq_cap,
            console_cap,
            mapped_bars: [0; MAX_PCI_BARS],
        };
    }
    0
}

/// Binds capabilities directly from the `DriverContext` passed to `module_init(ctx)`.
#[no_mangle]
pub extern "C" fn abanto_drv_bind_context(ctx: *const DriverContext) -> i32 {
    if ctx.is_null() {
        return SdkError::InvalidHeader as i32;
    }
    let c = unsafe { &*ctx };
    if c.abi_magic != ABANTO_ABI_MAGIC {
        return SdkError::InvalidHeader as i32;
    }
    abanto_drv_bind_caps(
        c.module_id,
        c.driver_rev,
        c.irq_line,
        c.mmio_phys,
        c.dma_phys,
        c.dma_bytes,
        c.pci_bar4,
        c.mmio_cap,
        c.dma_cap,
        c.irq_cap,
        c.console_cap,
    )
}

/// Registers an external `.adm` driver service by fixed ASCII name into the zero-heap
/// Service Registry. When `requested_id == 0`, dynamically allocates an ID `>= 1000`.
#[no_mangle]
pub extern "C" fn abanto_drv_register(
    name_ptr: *const u8,
    name_len: usize,
    requested_id: u16,
    version: u16,
    dispatch_fn: u64,
) -> i32 {
    if name_ptr.is_null() || name_len == 0 || name_len > SERVICE_NAME_MAX {
        return SdkError::InvalidName as i32;
    }
    let name = unsafe { core::slice::from_raw_parts(name_ptr, name_len) };
    let cap_handle = unsafe { (*core::ptr::addr_of!(DRV_HOST_STATE)).mmio_cap.handle };
    match register_service(name, requested_id, PKG_KIND_ADM, version, cap_handle, dispatch_fn) {
        Ok(assigned_id) => {
            unsafe {
                let st = &mut *core::ptr::addr_of_mut!(DRV_HOST_STATE);
                st.module_id = assigned_id;
                st.driver_rev = version;
            }
            assigned_id as i32
        }
        Err(err) => err as i32,
    }
}

/// Maps a capability-authorized PCI BAR MMIO window into the driver's isolated Ring-3 space.
#[no_mangle]
pub extern "C" fn abanto_drv_map_mmio(
    bar_index: u32,
    size_bytes: usize,
    out_vaddr: *mut u64,
) -> i32 {
    if out_vaddr.is_null() {
        return KernelVerdict::ArenaOutOfBounds as i32;
    }
    if (bar_index as usize) >= MAX_PCI_BARS || size_bytes == 0 {
        return SdkError::InvalidHeader as i32;
    }

    let (cap, pci_bar4, mmio_phys) = unsafe {
        let st = &*core::ptr::addr_of!(DRV_HOST_STATE);
        (st.mmio_cap, st.pci_bar4, st.mmio_phys)
    };

    if !cap.is_valid()
        || cap.kind != CapabilityKind::PciDeviceBar
        || cap.kernel_seal == 0
    {
        return SdkError::MissingCapability as i32;
    }

    let max_len = cap.byte_len as usize;
    if max_len > 0 && size_bytes > max_len {
        return SdkError::BufferTooSmall as i32;
    }

    let base_va = if cap.base_vaddr != 0 {
        cap.base_vaddr
    } else if bar_index == 4 && pci_bar4 != 0 {
        ADM_MMIO_VA.saturating_add(0x0010_0000)
    } else if mmio_phys != 0 || bar_index == 0 {
        ADM_MMIO_VA
    } else {
        return SdkError::NotFound as i32;
    };

    let bar_offset = if bar_index == 0 {
        0u64
    } else {
        (bar_index as u64).saturating_mul(0x0010_0000)
    };
    if max_len > 0 && (bar_offset as usize).saturating_add(size_bytes) > max_len {
        return SdkError::BufferTooSmall as i32;
    }

    let mapped_va = match base_va.checked_add(bar_offset) {
        Some(v) => v,
        None => return SdkError::BufferTooSmall as i32,
    };

    unsafe {
        (*core::ptr::addr_of_mut!(DRV_HOST_STATE)).mapped_bars[bar_index as usize] = mapped_va;
        core::ptr::write_unaligned(out_vaddr, mapped_va);
    }
    0
}

/// Allocates a zero-initialized DMA buffer from the fixed 64 KiB page-aligned static `.bss`
/// pool (strict zero-heap; zero `alloc` calls).
#[no_mangle]
pub extern "C" fn abanto_drv_alloc_static_dma(
    byte_len: usize,
    align: usize,
    out_vaddr: *mut u64,
    out_phys: *mut u64,
) -> i32 {
    if out_vaddr.is_null() || out_phys.is_null() {
        return KernelVerdict::ArenaOutOfBounds as i32;
    }
    if byte_len == 0 || byte_len > DRV_STATIC_DMA_BYTES {
        return SdkError::BufferTooSmall as i32;
    }

    let eff_align = if align == 0 { 64usize } else { align };
    if !eff_align.is_power_of_two() || eff_align > 4096 {
        return SdkError::InvalidHeader as i32;
    }

    let (dma_cap, ctx_dma_phys, ctx_dma_bytes) = unsafe {
        let st = &*core::ptr::addr_of!(DRV_HOST_STATE);
        (st.dma_cap, st.dma_phys, st.dma_bytes)
    };

    if dma_cap.base_vaddr != 0
        && (!dma_cap.is_valid()
            || dma_cap.kind != CapabilityKind::SharedMemoryPage
            || dma_cap.kernel_seal == 0)
    {
        return SdkError::MissingCapability as i32;
    }

    let cap_limit = if dma_cap.is_valid() && dma_cap.byte_len > 0 {
        (dma_cap.byte_len as usize).min(DRV_STATIC_DMA_BYTES)
    } else if ctx_dma_bytes > 0 {
        (ctx_dma_bytes as usize).min(DRV_STATIC_DMA_BYTES)
    } else {
        DRV_STATIC_DMA_BYTES
    };

    let aligned_offset = loop {
        let cur = DRV_DMA_CURSOR.load(Ordering::Acquire);
        let mask = eff_align - 1;
        let start = match cur.checked_add(mask) {
            Some(v) => v & !mask,
            None => return SdkError::BufferTooSmall as i32,
        };
        let end = match start.checked_add(byte_len) {
            Some(v) if v <= cap_limit => v,
            _ => return SdkError::BufferTooSmall as i32,
        };
        if DRV_DMA_CURSOR
            .compare_exchange_weak(cur, end, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            break start;
        }
    };

    let (va, pa) = unsafe {
        let pool = &mut *core::ptr::addr_of_mut!(DRV_STATIC_DMA_POOL);
        let slice = &mut pool.bytes[aligned_offset..aligned_offset + byte_len];
        let mut i = 0usize;
        while i < slice.len() {
            core::ptr::write_volatile(&mut slice[i], 0u8);
            i += 1;
        }
        let va_base = if dma_cap.is_valid() && dma_cap.base_vaddr != 0 {
            dma_cap.base_vaddr
        } else {
            pool.bytes.as_ptr() as u64
        };
        let pa_base = if ctx_dma_phys != 0 {
            ctx_dma_phys
        } else {
            pool.bytes.as_ptr() as u64
        };
        let Some(va_off) = va_base.checked_add(aligned_offset as u64) else {
            return SdkError::BufferTooSmall as i32;
        };
        let Some(va_end) = va_off.checked_add(byte_len as u64) else {
            return SdkError::BufferTooSmall as i32;
        };
        let Some(pa_off) = pa_base.checked_add(aligned_offset as u64) else {
            return SdkError::BufferTooSmall as i32;
        };
        if va_end >= 0x0000_8000_0000_0000 {
            return KernelVerdict::CapSealMismatch as i32;
        }
        (va_off, pa_off)
    };

    unsafe {
        core::ptr::write_unaligned(out_vaddr, va);
        core::ptr::write_unaligned(out_phys, pa);
    }
    0
}

/// Acknowledges a hardware interrupt on `irq_line` after verifying the bound `IrqLine` capability.
#[no_mangle]
pub extern "C" fn abanto_drv_ack_irq(irq_line: u8) -> i32 {
    let (irq_cap, bound_irq, hook) = unsafe {
        let st = &*core::ptr::addr_of!(DRV_HOST_STATE);
        (st.irq_cap, st.irq_line, *core::ptr::addr_of!(DRV_IRQ_ACK_HOOK))
    };
    if !irq_cap.is_valid()
        || irq_cap.kind != CapabilityKind::IrqChannel
        || irq_cap.kernel_seal == 0
    {
        return SdkError::MissingCapability as i32;
    }
    if bound_irq != 0xFF && bound_irq != irq_line {
        return KernelVerdict::CapSealMismatch as i32;
    }
    DRV_IRQ_ACK_COUNT.fetch_add(1, Ordering::AcqRel);
    if let Some(cb) = hook {
        return cb(irq_line, irq_cap.handle);
    }
    let _ = ab_yield();
    0
}

/// Sends a zero-heap IPC reply payload over `endpoint_cap` via `ab_ipc_send`.
#[no_mangle]
pub extern "C" fn abanto_drv_ipc_reply(
    endpoint_cap: u64,
    msg_ptr: *const u8,
    msg_len: usize,
) -> isize {
    if endpoint_cap == 0 {
        return SdkError::MissingCapability as isize;
    }
    if msg_ptr.is_null() {
        return KernelVerdict::ArenaOutOfBounds as isize;
    }
    if msg_len == 0 {
        return 0;
    }
    if msg_len > DRV_MAX_IPC_BYTES {
        return SdkError::BufferTooSmall as isize;
    }
    let slice = unsafe { core::slice::from_raw_parts(msg_ptr, msg_len) };
    let rc = ab_ipc_send(endpoint_cap, slice);
    if rc < 0 {
        rc as isize
    } else {
        msg_len as isize
    }
}

/// Logs a severity-prefixed ASCII message to the bound console port capability (stack buffer only).
#[no_mangle]
pub extern "C" fn abanto_drv_log(level: u32, msg_ptr: *const u8, msg_len: usize) -> i32 {
    if msg_ptr.is_null() {
        return KernelVerdict::ArenaOutOfBounds as i32;
    }
    let console_cap = unsafe { (*core::ptr::addr_of!(DRV_HOST_STATE)).console_cap.handle };
    if console_cap == 0 {
        return SdkError::MissingCapability as i32;
    }
    let prefix: &[u8] = match level {
        ABANTO_DRV_LOG_INFO => b"[DRV-INFO] ",
        ABANTO_DRV_LOG_WARN => b"[DRV-WARN] ",
        ABANTO_DRV_LOG_ERROR => b"[DRV-ERR] ",
        ABANTO_DRV_LOG_DEBUG => b"[DRV-DBG] ",
        _ => b"[DRV] ",
    };
    let take = msg_len.min(DRV_MAX_LOG_BYTES);
    let msg = unsafe { core::slice::from_raw_parts(msg_ptr, take) };
    let mut stack_buf = [0u8; 16 + DRV_MAX_LOG_BYTES + 1];
    let p_len = prefix.len();
    stack_buf[..p_len].copy_from_slice(prefix);
    stack_buf[p_len..p_len + take].copy_from_slice(msg);
    let mut total = p_len + take;
    if take == 0 || msg[take - 1] != b'\n' {
        stack_buf[total] = b'\n';
        total += 1;
    }
    let rc = ab_console_write(console_cap, &stack_buf[..total]);
    if rc < 0 {
        rc as i32
    } else {
        take as i32
    }
}
