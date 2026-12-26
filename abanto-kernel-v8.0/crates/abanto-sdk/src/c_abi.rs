//! Universal Freestanding C ABI (`crates/abanto-sdk/src/c_abi.rs`)
//!
//! Exports a stable `extern "C"` boundary matching `include/abanto_sdk.h` so C, C++,
//! Rust, and embedded runtimes (Wasm/Python) can compile directly into `.aep` (`AEP8`)
//! binaries with **100% `#![no_std]` and strict zero-heap guarantees**.
//!
//! All window handles, file descriptors, and I/O scratch buffers live in fixed-size
//! static `.bss` arrays; zero dynamic allocation occurs anywhere in this module.

use abanto_abi::gdi::{
    BufferHandle, GdiBatchOp, GdiBufferCommand, GdiOp, GdiPixelFormat, GdiRect, GdiRequest,
    GdiStatus, GDI_MAX_HEIGHT, GDI_MAX_WIDTH, GDI_PRESENT_VSYNC, GDI_USAGE_RENDER_TARGET,
    GDI_USAGE_SCANOUT,
};
use abanto_abi::module_lifecycle::{AbantoUri, AppContext, VfsOpKind, VfsOpRequest};
use abanto_abi::syscall::{sys_gdi_dispatch, sys_vfs_dispatch, SyscallError};
use abanto_abi::ABANTO_ABI_MAGIC;
use core::mem::size_of;

use crate::{resolve_service, SdkError, SERVICE_NAME_MAX, SVC_FS_ABANTOFS, SVC_GFX_GDI_V1};

/// Maximum concurrent windows tracked by the zero-heap C ABI table.
pub const MAX_C_ABI_WINDOWS: usize = 16;

/// Maximum concurrent open file descriptors tracked by the zero-heap C ABI table.
pub const MAX_C_ABI_FDS: usize = 16;

/// Base FD returned by `abanto_fs_open` (avoids POSIX stdio 0/1/2).
pub const C_ABI_FD_BASE: i32 = 3;

/// Fixed `.bss` scratch capacity for offset-seeking VFS reads.
pub const C_ABI_FS_SCRATCH_BYTES: usize = 4096;

/// Maximum characters rendered in a single `abanto_gui_draw_text` call.
pub const C_ABI_MAX_TEXT_LEN: usize = 256;

/// Maximum `GdiBufferCommand` entries flushed per text batch (8 * 52 = 416 bytes stack).
const TEXT_BATCH_CAP: usize = 8;
const GDI_CMD_SIZE: usize = size_of::<GdiBufferCommand>();

const _: () = assert!(GDI_CMD_SIZE == 52);

/// Open flags matching `ABANTO_FS_O_*` in `abanto_sdk.h`.
pub const VAULT_ACCESS_READ: u32 = 1 << 0;
pub const VAULT_ACCESS_WRITE: u32 = 1 << 1;
pub const VAULT_ACCESS_FORGE: u32 = 1 << 2;
pub const VAULT_ACCESS_TRUNC: u32 = 1 << 3;

#[repr(C)]
#[derive(Copy, Clone)]
struct CAbiCaps {
    gdi_cap: u64,
    fs_cap: u64,
    console_cap: u64,
}

impl CAbiCaps {
    const EMPTY: Self = Self {
        gdi_cap: 0,
        fs_cap: 0,
        console_cap: 0,
    };
}

#[derive(Copy, Clone)]
struct CAbiWindow {
    active: bool,
    width: u32,
    height: u32,
    buffer: BufferHandle,
    dirty_valid: bool,
    dirty_x0: i32,
    dirty_y0: i32,
    dirty_x1: i32,
    dirty_y1: i32,
    title_len: u8,
    title: [u8; 48],
}

impl CAbiWindow {
    const EMPTY: Self = Self {
        active: false,
        width: 0,
        height: 0,
        buffer: BufferHandle::INVALID,
        dirty_valid: false,
        dirty_x0: 0,
        dirty_y0: 0,
        dirty_x1: 0,
        dirty_y1: 0,
        title_len: 0,
        title: [0; 48],
    };

    fn mark_dirty(&mut self, x: i32, y: i32, w: u32, h: u32) {
        if w == 0 || h == 0 {
            return;
        }
        let cx0 = x.max(0);
        let cy0 = y.max(0);
        let cx1 = x.saturating_add(w as i32).min(self.width as i32);
        let cy1 = y.saturating_add(h as i32).min(self.height as i32);
        if cx1 <= cx0 || cy1 <= cy0 {
            return;
        }
        if !self.dirty_valid {
            self.dirty_valid = true;
            self.dirty_x0 = cx0;
            self.dirty_y0 = cy0;
            self.dirty_x1 = cx1;
            self.dirty_y1 = cy1;
        } else {
            if cx0 < self.dirty_x0 {
                self.dirty_x0 = cx0;
            }
            if cy0 < self.dirty_y0 {
                self.dirty_y0 = cy0;
            }
            if cx1 > self.dirty_x1 {
                self.dirty_x1 = cx1;
            }
            if cy1 > self.dirty_y1 {
                self.dirty_y1 = cy1;
            }
        }
    }

    fn dirty_rect(&self) -> GdiRect {
        if self.dirty_valid && self.dirty_x1 > self.dirty_x0 && self.dirty_y1 > self.dirty_y0 {
            GdiRect {
                x: self.dirty_x0,
                y: self.dirty_y0,
                width: (self.dirty_x1 - self.dirty_x0) as u32,
                height: (self.dirty_y1 - self.dirty_y0) as u32,
            }
        } else {
            GdiRect {
                x: 0,
                y: 0,
                width: self.width,
                height: self.height,
            }
        }
    }
}

#[derive(Copy, Clone)]
struct CAbiFd {
    active: bool,
    flags: u32,
    offset: usize,
    uri_len: u8,
    uri: [u8; 96],
}

impl CAbiFd {
    const EMPTY: Self = Self {
        active: false,
        flags: 0,
        offset: 0,
        uri_len: 0,
        uri: [0; 96],
    };

    fn uri_bytes(&self) -> &[u8] {
        &self.uri[..(self.uri_len as usize).min(96)]
    }
}

static mut C_ABI_CAPS: CAbiCaps = CAbiCaps::EMPTY;
static mut C_ABI_WINDOWS: [CAbiWindow; MAX_C_ABI_WINDOWS] = [CAbiWindow::EMPTY; MAX_C_ABI_WINDOWS];
static mut C_ABI_FDS: [CAbiFd; MAX_C_ABI_FDS] = [CAbiFd::EMPTY; MAX_C_ABI_FDS];
static mut C_ABI_IO_SCRATCH: [u8; C_ABI_FS_SCRATCH_BYTES] = [0; C_ABI_FS_SCRATCH_BYTES];

#[inline]
fn resolve_gdi_cap() -> u64 {
    let fallback = unsafe { (*core::ptr::addr_of!(C_ABI_CAPS)).gdi_cap };
    if let Some(entry) = resolve_service(SVC_GFX_GDI_V1) {
        if entry.cap_handle != 0 {
            return entry.cap_handle;
        }
    }
    fallback
}

#[inline]
fn resolve_fs_cap() -> u64 {
    let fallback = unsafe { (*core::ptr::addr_of!(C_ABI_CAPS)).fs_cap };
    if let Some(entry) = resolve_service(SVC_FS_ABANTOFS) {
        if entry.cap_handle != 0 {
            return entry.cap_handle;
        }
    }
    fallback
}

#[inline]
fn encode_gdi_cmd(cmd: &GdiBufferCommand, dst: &mut [u8]) {
    dst[0..4].copy_from_slice(&cmd.struct_size.to_le_bytes());
    dst[4..8].copy_from_slice(&cmd.op.to_le_bytes());
    dst[8..12].copy_from_slice(&cmd.target.id.to_le_bytes());
    dst[12..16].copy_from_slice(&cmd.target.generation.to_le_bytes());
    dst[16..20].copy_from_slice(&cmd.rect.x.to_le_bytes());
    dst[20..24].copy_from_slice(&cmd.rect.y.to_le_bytes());
    dst[24..28].copy_from_slice(&cmd.rect.width.to_le_bytes());
    dst[28..32].copy_from_slice(&cmd.rect.height.to_le_bytes());
    dst[32..36].copy_from_slice(&cmd.primary_color.to_le_bytes());
    dst[36..40].copy_from_slice(&cmd.secondary_color.to_le_bytes());
    dst[40] = cmd.alpha;
    dst[41] = cmd.flags;
    dst[42..44].copy_from_slice(&cmd._pad.to_le_bytes());
    dst[44..48].copy_from_slice(&cmd.data_offset.to_le_bytes());
    dst[48..52].copy_from_slice(&cmd.data_len.to_le_bytes());
}

#[inline]
fn win_index(win_id: i32) -> Option<usize> {
    if win_id < 1 {
        return None;
    }
    let idx = (win_id - 1) as usize;
    if idx < MAX_C_ABI_WINDOWS {
        Some(idx)
    } else {
        None
    }
}

#[inline]
fn fd_index(fd: i32) -> Option<usize> {
    if fd < C_ABI_FD_BASE {
        return None;
    }
    let idx = (fd - C_ABI_FD_BASE) as usize;
    if idx < MAX_C_ABI_FDS {
        Some(idx)
    } else {
        None
    }
}

fn flush_text_batch(
    gdi_cap: u64,
    target: BufferHandle,
    batch: &mut [u8; TEXT_BATCH_CAP * GDI_CMD_SIZE],
    cmd_count: &mut usize,
) -> i32 {
    if *cmd_count == 0 {
        return 0;
    }
    let byte_len = (*cmd_count) * GDI_CMD_SIZE;
    let mut req = GdiRequest::new(GdiOp::SubmitCommands);
    req.submit_cmds.target = target;
    req.submit_cmds.command_count = *cmd_count as u32;
    req.submit_cmds.batch_byte_len = byte_len as u32;
    req.data_len = byte_len as u32;
    let rc = sys_gdi_dispatch(gdi_cap, &mut req, &mut batch[..byte_len]);
    *cmd_count = 0;
    if rc < 0 {
        rc as i32
    } else if req.status != GdiStatus::Ok as i32 {
        req.status
    } else {
        0
    }
}

/// Compact 5x7 monochrome glyph bitmap table (printable ASCII 0x20..=0x7E) packed as
/// 7 rows of 5 bits (LSB = rightmost column, bit 4 = leftmost column).
#[inline]
fn glyph_5x7_rows(ch: u8) -> [u8; 7] {
    let c = if ch >= b'a' && ch <= b'z' {
        ch - (b'a' - b'A')
    } else {
        ch
    };
    match c {
        b' ' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
        b'!' => [0x04, 0x04, 0x04, 0x04, 0x04, 0x00, 0x04],
        b'-' => [0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00],
        b'.' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x0C, 0x0C],
        b':' => [0x00, 0x0C, 0x0C, 0x00, 0x0C, 0x0C, 0x00],
        b'/' => [0x01, 0x02, 0x02, 0x04, 0x08, 0x08, 0x10],
        b'_' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1F],
        b'(' => [0x02, 0x04, 0x08, 0x08, 0x08, 0x04, 0x02],
        b')' => [0x08, 0x04, 0x02, 0x02, 0x02, 0x04, 0x08],
        b',' => [0x00, 0x00, 0x00, 0x00, 0x04, 0x04, 0x08],
        b'=' => [0x00, 0x00, 0x1F, 0x00, 0x1F, 0x00, 0x00],
        b'+' => [0x00, 0x04, 0x04, 0x1F, 0x04, 0x04, 0x00],
        b'0' => [0x0E, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0E],
        b'1' => [0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E],
        b'2' => [0x0E, 0x11, 0x01, 0x06, 0x08, 0x10, 0x1F],
        b'3' => [0x1F, 0x02, 0x04, 0x06, 0x01, 0x11, 0x0E],
        b'4' => [0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02],
        b'5' => [0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E],
        b'6' => [0x06, 0x08, 0x10, 0x1E, 0x11, 0x11, 0x0E],
        b'7' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08],
        b'8' => [0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E],
        b'9' => [0x0E, 0x11, 0x11, 0x0F, 0x01, 0x02, 0x0C],
        b'A' => [0x0E, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        b'B' => [0x1E, 0x11, 0x11, 0x1E, 0x11, 0x11, 0x1E],
        b'C' => [0x0E, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0E],
        b'D' => [0x1C, 0x12, 0x11, 0x11, 0x11, 0x12, 0x1C],
        b'E' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x1F],
        b'F' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x10],
        b'G' => [0x0E, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0F],
        b'H' => [0x11, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        b'I' => [0x0E, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E],
        b'J' => [0x07, 0x02, 0x02, 0x02, 0x12, 0x12, 0x0C],
        b'K' => [0x11, 0x12, 0x14, 0x18, 0x14, 0x12, 0x11],
        b'L' => [0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1F],
        b'M' => [0x11, 0x1B, 0x15, 0x15, 0x11, 0x11, 0x11],
        b'N' => [0x11, 0x19, 0x15, 0x13, 0x11, 0x11, 0x11],
        b'O' => [0x0E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        b'P' => [0x1E, 0x11, 0x11, 0x1E, 0x10, 0x10, 0x10],
        b'Q' => [0x0E, 0x11, 0x11, 0x11, 0x15, 0x12, 0x0D],
        b'R' => [0x1E, 0x11, 0x11, 0x1E, 0x14, 0x12, 0x11],
        b'S' => [0x0F, 0x10, 0x10, 0x0E, 0x01, 0x01, 0x1E],
        b'T' => [0x1F, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04],
        b'U' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        b'V' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x0A, 0x04],
        b'W' => [0x11, 0x11, 0x11, 0x15, 0x15, 0x1B, 0x11],
        b'X' => [0x11, 0x11, 0x0A, 0x04, 0x0A, 0x11, 0x11],
        b'Y' => [0x11, 0x11, 0x0A, 0x04, 0x04, 0x04, 0x04],
        b'Z' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x10, 0x1F],
        _ => [0x1F, 0x11, 0x11, 0x11, 0x11, 0x11, 0x1F],
    }
}

/// Binds raw capability handles for freestanding C/C++/Wasm `.aep` callers.
#[no_mangle]
pub extern "C" fn abanto_sdk_bind_caps(gdi_cap: u64, fs_cap: u64, console_cap: u64) -> i32 {
    unsafe {
        let caps = &mut *core::ptr::addr_of_mut!(C_ABI_CAPS);
        caps.gdi_cap = gdi_cap;
        caps.fs_cap = fs_cap;
        caps.console_cap = console_cap;
    }
    0
}

/// Binds capabilities directly from an `AppContext` passed to `app_main(ctx)`.
#[no_mangle]
pub extern "C" fn abanto_sdk_bind_app_context(ctx: *const AppContext) -> i32 {
    if ctx.is_null() {
        return SdkError::InvalidHeader as i32;
    }
    let c = unsafe { &*ctx };
    if c.abi_magic != ABANTO_ABI_MAGIC {
        return SdkError::InvalidHeader as i32;
    }
    abanto_sdk_bind_caps(
        c.gpu_ring_cap.handle,
        c.afs_file_cap.handle,
        c.console_cap.handle,
    )
}

/// Resolves a registered ABANTO-OS service by ASCII name and returns its runtime ID (`0` if not found).
#[no_mangle]
pub extern "C" fn abanto_service_resolve(name_ptr: *const u8, name_len: usize) -> u32 {
    if name_ptr.is_null() || name_len == 0 || name_len > SERVICE_NAME_MAX {
        return 0;
    }
    let name = unsafe { core::slice::from_raw_parts(name_ptr, name_len) };
    match resolve_service(name) {
        Some(entry) => entry.runtime_id as u32,
        None => 0,
    }
}

/// Allocates a GDI v1.0 backing surface and registers a window slot (`win_id >= 1`), or negative error.
#[no_mangle]
pub extern "C" fn abanto_gui_create_window(
    title_ptr: *const u8,
    title_len: usize,
    w: u32,
    h: u32,
) -> i32 {
    if w == 0 || h == 0 || w > GDI_MAX_WIDTH || h > GDI_MAX_HEIGHT {
        return SdkError::InvalidHeader as i32;
    }
    let gdi_cap = resolve_gdi_cap();
    if gdi_cap == 0 {
        return SdkError::MissingCapability as i32;
    }

    let slot_idx = unsafe {
        let wins = &*core::ptr::addr_of!(C_ABI_WINDOWS);
        let mut found: Option<usize> = None;
        let mut i = 0usize;
        while i < MAX_C_ABI_WINDOWS {
            if !wins[i].active {
                found = Some(i);
                break;
            }
            i += 1;
        }
        found
    };
    let Some(idx) = slot_idx else {
        return SdkError::RegistryFull as i32;
    };

    let stride = match w.checked_mul(4) {
        Some(s) => s,
        None => return SdkError::BufferTooSmall as i32,
    };
    let mut req = GdiRequest::new(GdiOp::CreateBuffer);
    req.create_buf.width = w;
    req.create_buf.height = h;
    req.create_buf.stride_bytes = stride;
    req.create_buf.format = GdiPixelFormat::Argb8888 as u32;
    req.create_buf.usage_flags = GDI_USAGE_SCANOUT | GDI_USAGE_RENDER_TARGET;

    let mut sideband = [0u8; 4];
    let rc = sys_gdi_dispatch(gdi_cap, &mut req, &mut sideband);
    if rc < 0 {
        return rc as i32;
    }
    if req.status != GdiStatus::Ok as i32 || !req.create_buf.out_handle.is_valid() {
        return if req.status != 0 {
            req.status
        } else {
            SdkError::IoError as i32
        };
    }

    let mut win = CAbiWindow::EMPTY;
    win.active = true;
    win.width = w;
    win.height = h;
    win.buffer = req.create_buf.out_handle;
    if !title_ptr.is_null() && title_len > 0 {
        let copy_len = title_len.min(win.title.len());
        let src = unsafe { core::slice::from_raw_parts(title_ptr, copy_len) };
        win.title[..copy_len].copy_from_slice(src);
        win.title_len = copy_len as u8;
    }
    win.mark_dirty(0, 0, w, h);

    unsafe {
        (*core::ptr::addr_of_mut!(C_ABI_WINDOWS))[idx] = win;
    }
    (idx + 1) as i32
}

/// Fills a solid ARGB rectangle inside `win_id` via GDI v1.0 `SubmitCommands`.
#[no_mangle]
pub extern "C" fn abanto_gui_draw_rect(
    win_id: i32,
    x: i32,
    y: i32,
    w: u32,
    h: u32,
    argb: u32,
) -> i32 {
    let Some(idx) = win_index(win_id) else {
        return SdkError::NotFound as i32;
    };
    if w == 0 || h == 0 {
        return 0;
    }
    let gdi_cap = resolve_gdi_cap();
    if gdi_cap == 0 {
        return SdkError::MissingCapability as i32;
    }
    let target = unsafe {
        let win = &(*core::ptr::addr_of!(C_ABI_WINDOWS))[idx];
        if !win.active || !win.buffer.is_valid() {
            return SdkError::NotFound as i32;
        }
        win.buffer
    };

    let cmd = GdiBufferCommand {
        struct_size: GdiBufferCommand::SIZE,
        op: GdiBatchOp::FillRect as u32,
        target,
        rect: GdiRect {
            x,
            y,
            width: w,
            height: h,
        },
        primary_color: argb,
        secondary_color: 0,
        alpha: ((argb >> 24) & 0xFF) as u8,
        flags: 0,
        _pad: 0,
        data_offset: 0,
        data_len: 0,
    };

    let mut sideband = [0u8; GDI_CMD_SIZE];
    encode_gdi_cmd(&cmd, &mut sideband);

    let mut req = GdiRequest::new(GdiOp::SubmitCommands);
    req.submit_cmds.target = target;
    req.submit_cmds.command_count = 1;
    req.submit_cmds.batch_byte_len = GDI_CMD_SIZE as u32;
    req.data_len = GDI_CMD_SIZE as u32;

    let rc = sys_gdi_dispatch(gdi_cap, &mut req, &mut sideband);
    if rc < 0 {
        return rc as i32;
    }
    if req.status != GdiStatus::Ok as i32 {
        return req.status;
    }

    unsafe {
        (*core::ptr::addr_of_mut!(C_ABI_WINDOWS))[idx].mark_dirty(x, y, w, h);
    }
    0
}

/// Renders ASCII text into `win_id` using zero-heap batched 5x7 glyph `FillRect` commands.
/// Returns the number of characters rendered, or a negative error code.
#[no_mangle]
pub extern "C" fn abanto_gui_draw_text(
    win_id: i32,
    x: i32,
    y: i32,
    text_ptr: *const u8,
    text_len: usize,
    argb: u32,
) -> i32 {
    let Some(idx) = win_index(win_id) else {
        return SdkError::NotFound as i32;
    };
    if text_ptr.is_null() {
        return SdkError::InvalidName as i32;
    }
    if text_len == 0 {
        return 0;
    }
    let gdi_cap = resolve_gdi_cap();
    if gdi_cap == 0 {
        return SdkError::MissingCapability as i32;
    }
    let target = unsafe {
        let win = &(*core::ptr::addr_of!(C_ABI_WINDOWS))[idx];
        if !win.active || !win.buffer.is_valid() {
            return SdkError::NotFound as i32;
        }
        win.buffer
    };

    let len = text_len.min(C_ABI_MAX_TEXT_LEN);
    let text = unsafe { core::slice::from_raw_parts(text_ptr, len) };
    let alpha = ((argb >> 24) & 0xFF) as u8;
    let mut batch = [0u8; TEXT_BATCH_CAP * GDI_CMD_SIZE];
    let mut cmd_count = 0usize;

    let mut cur_x = x;
    let mut cur_y = y;
    let mut drawn = 0i32;

    let mut ci = 0usize;
    while ci < len {
        let ch = text[ci];
        ci += 1;
        if ch == b'\n' {
            cur_x = x;
            cur_y = cur_y.saturating_add(9);
            continue;
        }
        let rows = glyph_5x7_rows(ch);
        let mut row = 0usize;
        while row < 7 {
            let bits = rows[row];
            let mut col = 0usize;
            while col < 5 {
                if ((bits >> (4 - col)) & 1) != 0 {
                    // Coalesce horizontal runs in the same glyph row to minimize GDI commands.
                    let run_start = col;
                    while col < 5 && ((bits >> (4 - col)) & 1) != 0 {
                        col += 1;
                    }
                    let run_w = (col - run_start) as u32;
                    let cmd = GdiBufferCommand {
                        struct_size: GdiBufferCommand::SIZE,
                        op: GdiBatchOp::FillRect as u32,
                        target,
                        rect: GdiRect {
                            x: cur_x.saturating_add(run_start as i32),
                            y: cur_y.saturating_add(row as i32),
                            width: run_w,
                            height: 1,
                        },
                        primary_color: argb,
                        secondary_color: 0,
                        alpha,
                        flags: 0,
                        _pad: 0,
                        data_offset: 0,
                        data_len: 0,
                    };
                    let off = cmd_count * GDI_CMD_SIZE;
                    encode_gdi_cmd(&cmd, &mut batch[off..off + GDI_CMD_SIZE]);
                    cmd_count += 1;
                    if cmd_count == TEXT_BATCH_CAP {
                        let frc = flush_text_batch(gdi_cap, target, &mut batch, &mut cmd_count);
                        if frc < 0 {
                            return frc;
                        }
                    }
                } else {
                    col += 1;
                }
            }
            row += 1;
        }
        cur_x = cur_x.saturating_add(6);
        drawn = drawn.saturating_add(1);
    }

    let frc = flush_text_batch(gdi_cap, target, &mut batch, &mut cmd_count);
    if frc < 0 {
        return frc;
    }

    let total_w = (len as u32).saturating_mul(6);
    let total_h = (cur_y.saturating_sub(y).max(0) as u32).saturating_add(7);
    unsafe {
        (*core::ptr::addr_of_mut!(C_ABI_WINDOWS))[idx].mark_dirty(x, y, total_w, total_h);
    }
    drawn
}

/// Presents the dirty region of `win_id` via GDI v1.0 `Present` (vsync-synchronized).
#[no_mangle]
pub extern "C" fn abanto_gui_present(win_id: i32) -> i32 {
    let Some(idx) = win_index(win_id) else {
        return SdkError::NotFound as i32;
    };
    let gdi_cap = resolve_gdi_cap();
    if gdi_cap == 0 {
        return SdkError::MissingCapability as i32;
    }
    let (target, dirty) = unsafe {
        let win = &(*core::ptr::addr_of!(C_ABI_WINDOWS))[idx];
        if !win.active || !win.buffer.is_valid() {
            return SdkError::NotFound as i32;
        }
        (win.buffer, win.dirty_rect())
    };

    let mut req = GdiRequest::new(GdiOp::Present);
    req.present.sync_flags = GDI_PRESENT_VSYNC;
    req.present.buffer = target;
    req.present.dirty_rect = dirty;
    let mut sideband = [0u8; 4];
    let rc = sys_gdi_dispatch(gdi_cap, &mut req, &mut sideband);
    if rc < 0 {
        return rc as i32;
    }
    if req.status != GdiStatus::Ok as i32 {
        return req.status;
    }

    unsafe {
        (*core::ptr::addr_of_mut!(C_ABI_WINDOWS))[idx].dirty_valid = false;
    }
    0
}

/// Opens an official `abanto://` or `usb0://` VFS URI and returns a descriptor (`>= 3`).
#[no_mangle]
pub extern "C" fn abanto_fs_open(path_ptr: *const u8, path_len: usize, flags: u32) -> i32 {
    if path_ptr.is_null() || path_len == 0 || path_len > 96 {
        return SyscallError::InvalidUriScheme as i32;
    }
    let raw_uri = unsafe { core::slice::from_raw_parts(path_ptr, path_len) };
    if AbantoUri::parse(raw_uri).is_err() {
        return SyscallError::InvalidUriScheme as i32;
    }
    let fs_cap = resolve_fs_cap();
    if fs_cap == 0 {
        return SdkError::MissingCapability as i32;
    }

    let slot_idx = unsafe {
        let fds = &*core::ptr::addr_of!(C_ABI_FDS);
        let mut found: Option<usize> = None;
        let mut i = 0usize;
        while i < MAX_C_ABI_FDS {
            if !fds[i].active {
                found = Some(i);
                break;
            }
            i += 1;
        }
        found
    };
    let Some(idx) = slot_idx else {
        return SdkError::RegistryFull as i32;
    };

    let mut entry = CAbiFd::EMPTY;
    entry.active = true;
    entry.flags = if flags == 0 { VAULT_ACCESS_READ } else { flags };
    entry.offset = 0;
    entry.uri_len = path_len as u8;
    entry.uri[..path_len].copy_from_slice(raw_uri);

    unsafe {
        (*core::ptr::addr_of_mut!(C_ABI_FDS))[idx] = entry;
    }
    C_ABI_FD_BASE + (idx as i32)
}

/// Reads up to `len` bytes from an open descriptor `fd` via zero-heap `sys_vfs_dispatch`.
#[no_mangle]
pub extern "C" fn abanto_fs_read(fd: i32, buf: *mut u8, len: usize) -> isize {
    let Some(idx) = fd_index(fd) else {
        return SdkError::NotFound as isize;
    };
    if buf.is_null() {
        return SyscallError::InvalidPointer as isize;
    }
    if len == 0 {
        return 0;
    }
    let fs_cap = resolve_fs_cap();
    if fs_cap == 0 {
        return SdkError::MissingCapability as isize;
    }

    let (flags, offset, uri_buf, uri_len) = unsafe {
        let entry = &(*core::ptr::addr_of!(C_ABI_FDS))[idx];
        if !entry.active {
            return SdkError::NotFound as isize;
        }
        (entry.flags, entry.offset, entry.uri, entry.uri_len as usize)
    };
    if (flags & VAULT_ACCESS_READ) == 0 {
        return SyscallError::PermissionDenied as isize;
    }
    let uri = &uri_buf[..uri_len.min(96)];
    let mut req = match VfsOpRequest::try_new(VfsOpKind::Cat, uri, b"") {
        Ok(r) => r,
        Err(_) => return SyscallError::InvalidUriScheme as isize,
    };

    if offset == 0 {
        let cap = len.min(u32::MAX as usize);
        req.data_ptr = buf as u64;
        req.data_cap = cap as u32;
        let rc = sys_vfs_dispatch(fs_cap, &mut req);
        if rc < 0 {
            return rc as isize;
        }
        let n = (req.bytes_transferred as usize).min(cap);
        unsafe {
            (*core::ptr::addr_of_mut!(C_ABI_FDS))[idx].offset = n;
        }
        return n as isize;
    }

    // Offset > 0: stage through static `.bss` scratch (zero stack, zero heap).
    let scratch = unsafe { &mut *core::ptr::addr_of_mut!(C_ABI_IO_SCRATCH) };
    req.data_ptr = scratch.as_mut_ptr() as u64;
    req.data_cap = scratch.len() as u32;
    let rc = sys_vfs_dispatch(fs_cap, &mut req);
    if rc < 0 {
        return rc as isize;
    }
    let total = (req.bytes_transferred as usize).min(scratch.len());
    if offset >= total {
        return 0;
    }
    let take = (total - offset).min(len);
    let dst = unsafe { core::slice::from_raw_parts_mut(buf, take) };
    dst.copy_from_slice(&scratch[offset..offset + take]);
    unsafe {
        (*core::ptr::addr_of_mut!(C_ABI_FDS))[idx].offset = offset + take;
    }
    take as isize
}

/// Writes up to `len` bytes to an open descriptor `fd` via zero-heap `sys_vfs_dispatch`.
#[no_mangle]
pub extern "C" fn abanto_fs_write(fd: i32, buf: *const u8, len: usize) -> isize {
    let Some(idx) = fd_index(fd) else {
        return SdkError::NotFound as isize;
    };
    if buf.is_null() {
        return SyscallError::InvalidPointer as isize;
    }
    if len == 0 {
        return 0;
    }
    let fs_cap = resolve_fs_cap();
    if fs_cap == 0 {
        return SdkError::MissingCapability as isize;
    }

    let (flags, uri_buf, uri_len) = unsafe {
        let entry = &(*core::ptr::addr_of!(C_ABI_FDS))[idx];
        if !entry.active {
            return SdkError::NotFound as isize;
        }
        (entry.flags, entry.uri, entry.uri_len as usize)
    };
    if (flags & VAULT_ACCESS_WRITE) == 0 {
        return SyscallError::PermissionDenied as isize;
    }
    let uri = &uri_buf[..uri_len.min(96)];
    let mut req = match VfsOpRequest::try_new(VfsOpKind::Write, uri, b"") {
        Ok(r) => r,
        Err(_) => return SyscallError::InvalidUriScheme as isize,
    };

    let n = len.min(u32::MAX as usize);
    req.data_ptr = buf as u64;
    req.data_len = n as u32;
    req.data_cap = n as u32;
    let rc = sys_vfs_dispatch(fs_cap, &mut req);
    if rc < 0 {
        return rc as isize;
    }
    unsafe {
        let entry = &mut (*core::ptr::addr_of_mut!(C_ABI_FDS))[idx];
        let _ = entry.uri_bytes();
        entry.offset = entry.offset.saturating_add(n);
    }
    n as isize
}

/// Closes an open descriptor slot in the zero-heap C ABI table.
#[no_mangle]
pub extern "C" fn abanto_fs_close(fd: i32) -> i32 {
    let Some(idx) = fd_index(fd) else {
        return SdkError::NotFound as i32;
    };
    unsafe {
        let entry = &mut (*core::ptr::addr_of_mut!(C_ABI_FDS))[idx];
        if !entry.active {
            return SdkError::NotFound as i32;
        }
        *entry = CAbiFd::EMPTY;
    }
    0
}

/// Creates a zero-copy capability grant sharing `[owner_va, owner_va + byte_len)` with
/// `peer_domain` (`0` = any authorized `.adm` driver sandbox).
/// Returns `0` on success (writing `*out_grant_id`), or negative `SyscallError`.
#[no_mangle]
pub extern "C" fn abanto_grant_create(
    owner_va: u64,
    byte_len: u64,
    peer_domain: u64,
    perms: u32,
    flags: u32,
    out_grant_id: *mut u64,
) -> i32 {
    if out_grant_id.is_null() {
        return SyscallError::InvalidPointer as i32;
    }
    let mut req = abanto_abi::grant::GrantCreateRequest::new(
        owner_va,
        byte_len,
        peer_domain,
        perms,
        flags,
    );
    let rc = abanto_abi::syscall::sys_grant_create(&mut req);
    if rc < 0 {
        return rc as i32;
    }
    unsafe {
        core::ptr::write_unaligned(out_grant_id, req.out_grant_id);
    }
    0
}

/// Maps an authorized zero-copy grant directly into the caller's Ring-3 page table at `peer_va`.
/// Returns mapped byte count on success (`> 0`), or negative `SyscallError`.
#[no_mangle]
pub extern "C" fn abanto_grant_map(grant_id: u64, peer_va: u64, req_perms: u32) -> isize {
    abanto_abi::syscall::sys_grant_map(grant_id, peer_va, req_perms) as isize
}

/// Revokes a zero-copy grant owned by the calling domain, unmapping peer PTEs and flushing TLB.
/// Returns `0` on success, or negative `SyscallError`.
#[no_mangle]
pub extern "C" fn abanto_grant_revoke(grant_id: u64) -> i32 {
    abanto_abi::syscall::sys_grant_revoke(grant_id) as i32
}

/// Initializes a lock-free SPSC `DoorbellRingHeader` inside an aligned shared grant page.
/// Returns `0` on success, or negative `SyscallError`.
#[no_mangle]
pub extern "C" fn abanto_doorbell_init(
    ring_ptr: *mut abanto_abi::doorbell::DoorbellRingHeader,
    doorbell_id: u64,
    owner_domain: u32,
    peer_domain: u32,
) -> i32 {
    if ring_ptr.is_null() {
        return SyscallError::InvalidPointer as i32;
    }
    if ((ring_ptr as usize) & 63) != 0 {
        return SyscallError::InvalidPointer as i32;
    }
    unsafe {
        (*ring_ptr).init_in_place(doorbell_id, owner_domain, peer_domain);
    }
    0
}

/// Registers an async kernel doorbell channel backed by an existing zero-copy grant (`grant_id`).
/// Returns `0` on success (writing `*out_doorbell_id`), or negative `SyscallError`.
#[no_mangle]
pub extern "C" fn abanto_doorbell_register(
    grant_id: u64,
    peer_domain: u64,
    flags: u32,
    out_doorbell_id: *mut u64,
) -> i32 {
    if grant_id == 0 {
        return SyscallError::InvalidCapability as i32;
    }
    let rc = abanto_abi::syscall::sys_doorbell_register(grant_id, peer_domain, flags as u64);
    if rc < 0 {
        return rc as i32;
    }
    if !out_doorbell_id.is_null() {
        unsafe {
            core::ptr::write_unaligned(out_doorbell_id, rc as u64);
        }
    }
    0
}

/// Pushes a single `DoorbellDesc` onto an SPSC doorbell ring without syscalls.
/// Returns `0` on success, `-5` (`BufferTooSmall`) if full, or negative `SyscallError`.
#[no_mangle]
pub extern "C" fn abanto_doorbell_push(
    ring_ptr: *const abanto_abi::doorbell::DoorbellRingHeader,
    desc: *const abanto_abi::doorbell::DoorbellDesc,
) -> i32 {
    if ring_ptr.is_null() || desc.is_null() {
        return SyscallError::InvalidPointer as i32;
    }
    let hdr = unsafe { &*ring_ptr };
    if !hdr.is_valid() {
        return SdkError::InvalidHeader as i32;
    }
    let entry = unsafe { core::ptr::read_unaligned(desc) };
    match hdr.try_push(&entry) {
        Ok(()) => 0,
        Err(()) => SdkError::BufferTooSmall as i32,
    }
}

/// Pops one `DoorbellDesc` from an SPSC doorbell ring without syscalls.
/// Returns `1` if an entry was written to `out_desc`, `0` if empty, or negative `SdkError`/`SyscallError`.
#[no_mangle]
pub extern "C" fn abanto_doorbell_pop(
    ring_ptr: *const abanto_abi::doorbell::DoorbellRingHeader,
    out_desc: *mut abanto_abi::doorbell::DoorbellDesc,
) -> i32 {
    if ring_ptr.is_null() || out_desc.is_null() {
        return SyscallError::InvalidPointer as i32;
    }
    let hdr = unsafe { &*ring_ptr };
    if !hdr.is_valid() {
        return SdkError::InvalidHeader as i32;
    }
    match hdr.try_pop() {
        Some(desc) => {
            unsafe {
                core::ptr::write_unaligned(out_desc, desc);
            }
            1
        }
        None => 0,
    }
}

/// Notifies the kernel / peer domain that `batch_count` descriptors are ready on `doorbell_id`.
#[no_mangle]
pub extern "C" fn abanto_doorbell_ring(doorbell_id: u64, batch_count: u64) -> isize {
    if doorbell_id == 0 {
        return SyscallError::InvalidCapability as isize;
    }
    abanto_abi::syscall::sys_doorbell_ring(doorbell_id, batch_count) as isize
}

/// Core-pinned zero-syscall Ring-3 <-> Ring-3 fastpath push.
#[no_mangle]
pub extern "C" fn abanto_doorbell_push_fastpath(
    ring_ptr: *const abanto_abi::doorbell::DoorbellRingHeader,
    desc: *const abanto_abi::doorbell::DoorbellDesc,
) -> i32 {
    abanto_doorbell_push(ring_ptr, desc)
}

/// Pins the calling domain to a specific AP core ID for zero-syscall core-affinity IPC.
#[no_mangle]
pub extern "C" fn abanto_domain_pin_core(core_id: u64) -> isize {
    unsafe {
        abanto_abi::syscall::syscall3(
            abanto_abi::syscall::SyscallNumber::PinDomainCore,
            core_id,
            0,
            0,
        ) as isize
    }
}

