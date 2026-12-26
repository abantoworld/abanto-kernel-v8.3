//! Chrome-Clone Sandboxed User Application (`chrome.aep`, `AEP8`, `app_id = 203`)
//!
//! 100% `#![no_std]`, zero-heap Ring-3 native web browser:
//! - 1024x768 Chrome-style UI with 4 static tabs, Back/Forward/Reload/Home,
//!   interactive Omnibox URL/search bar, bookmarks bar, status bar, and scroll viewport (`ui.rs`)
//! - Live HTTPS/HTTP client via `netstack.adm` (`id=212`) with DNS, TLS 1.3,
//!   HTTP/1.1 + HTTP/2 framing, 301/302 redirects, chunked decoding, and static
//!   `[u8; 262144]` response buffer (`net.rs`)
//! - Streaming 512-node fixed-arena HTML5 DOM parser (`dom.rs`)
//! - CSS3 Stylesheet + inline `style=` engine (`css.rs`)
//! - Embedded JS (`document.getElementById`, `.textContent`, `.style`, `fetch`) (`js.rs`)
//! - 60 FPS Remote Chromium/V8 Bridge (`CRB1`) packet codec (`bridge.rs`)
//! - Isolated AppData sandbox: `abanto://users/appdata/chrome/` (ZERO hardware access)

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

mod bridge;
mod css;
mod dom;
mod js;
mod net;
mod ui;

use abanto_abi::asutra_ring::AsutraCommandRing;
use abanto_abi::input_ring::AsutraInputEvent;
use abanto_abi::module_lifecycle::{AepAppFn, AppContext};
use abanto_abi::fabric_channel::ChromiumBridgeMsgKind;
use abanto_abi::sovereign_call::{ab_console_write, ab_exit, ab_gpu_submit};
use abanto_abi::ABANTO_ABI_MAGIC;
use core::panic::PanicInfo;

use crate::bridge::encode_bridge_packet;
use crate::ui::{BROWSER, CHROME_WIN_H, CHROME_WIN_W};

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    ab_exit(-1i64 as u64);
}

#[used]
#[link_section = ".aep_exports"]
static AEP_EXPORTS: [AepAppFn; 2] = [app_main, app_close];

fn render_if_capable(a: &mut AppContext) {
    if a.gpu_ring_cap.is_valid() && a.gpu_ring_cap.base_vaddr != 0 {
        let ring = unsafe { &*(a.gpu_ring_cap.base_vaddr as *const AsutraCommandRing) };
        if ring.magic == AsutraCommandRing::RING_MAGIC {
            let browser = unsafe { &mut *core::ptr::addr_of_mut!(BROWSER) };
            browser.render_to_ring(ring);
            let _ = ab_gpu_submit(a.gpu_ring_cap.handle);
            a.status_flags |= 0x2;
        }
    }
}

#[no_mangle]
#[link_section = ".text.app_main"]
pub extern "C" fn app_main(ctx: *mut AppContext) -> i64 {
    if ctx.is_null() {
        return -1;
    }
    let a = unsafe { &mut *ctx };
    if a.abi_magic != ABANTO_ABI_MAGIC {
        return -2;
    }

    let browser = unsafe { &mut *core::ptr::addr_of_mut!(BROWSER) };
    let win_w = if a.window_w >= 320 { a.window_w } else { CHROME_WIN_W as u32 };
    let win_h = if a.window_h >= 240 { a.window_h } else { CHROME_WIN_H as u32 };
    if !browser.initialized {
        browser.init(a.window_x, a.window_y, win_w, win_h, 0);
    } else {
        browser.win_x = a.window_x;
        browser.win_y = a.window_y;
        browser.win_w = win_w as i32;
        browser.win_h = win_h as i32;
    }

    // Prepare CRB1 Remote Chromium/V8 60 FPS Bridge hello packet
    let mut bridge_pkt = [0u8; 64];
    let _blen = encode_bridge_packet(
        &mut bridge_pkt,
        ChromiumBridgeMsgKind::Hello,
        60,
        1,
        b"chrome.aep/8.1",
    );

    if a.user_heap_vaddr != 0 && a.user_heap_bytes >= 128 {
        let heap = a.user_heap_vaddr as *mut u64;
        unsafe {
            core::ptr::write_volatile(heap, 0x4145_5038_C803_0001);
            core::ptr::write_volatile(heap.add(1), browser.js.executed_stmts as u64);
            core::ptr::write_volatile(heap.add(2), browser.dom.count as u64);
        }
    }

    let mut appdata_uri_buf = [0u8; 96];
    let mut appdata_ready = false;
    if let Ok(scoped_uri) = a.open_scoped_appdata_file(b"bookmarks.dat", true, &mut appdata_uri_buf) {
        let drivers_blocked = a
            .authorize_appdata_uri(b"abanto://system/drivers/netstack.adm", true)
            .is_err();
        let apps_blocked = a
            .authorize_appdata_uri(b"abanto://apps/chrome.aep", false)
            .is_err();
        let cross_blocked = a
            .authorize_appdata_uri(b"abanto://users/appdata/firefox/session.dat", true)
            .is_err();
        if drivers_blocked && apps_blocked && cross_blocked {
            appdata_ready = true;
            if a.user_heap_vaddr != 0 && a.user_heap_bytes >= 160 {
                let dst = (a.user_heap_vaddr + 32) as *mut u8;
                let n = scoped_uri.len().min(96);
                unsafe {
                    core::ptr::copy_nonoverlapping(scoped_uri.as_ptr(), dst, n);
                }
            }
        }
    }

    render_if_capable(a);

    a.status_flags |= 0x1;
    a.frame_counter = a.frame_counter.wrapping_add(1);
    if appdata_ready {
        a.status_flags |= 0x4;
        let _ = ab_console_write(
            a.console_cap.handle,
            b"[AEP:chrome] v8.1 ready (1024x768, 4 tabs, 512-node DOM, 256KiB HTTP, TLS1.3, sandbox RW).\n",
        );
    } else {
        let _ = ab_console_write(
            a.console_cap.handle,
            b"[AEP:chrome] app_main() running in Zero-HW Ring-3 sandbox.\n",
        );
    }
    0
}

/// Navigates the active tab (supports live HTTPS/HTTP when a `net_sock_cap` is provided).
#[no_mangle]
pub extern "C" fn app_navigate(
    ctx: *mut AppContext,
    url_ptr: *const u8,
    url_len: usize,
    net_sock_cap: u64,
) -> i64 {
    if ctx.is_null() || url_ptr.is_null() || url_len == 0 {
        return -1;
    }
    let a = unsafe { &mut *ctx };
    if a.abi_magic != ABANTO_ABI_MAGIC {
        return -2;
    }
    let url = unsafe { core::slice::from_raw_parts(url_ptr, url_len.min(net::MAX_URL_BYTES)) };
    let browser = unsafe { &mut *core::ptr::addr_of_mut!(BROWSER) };
    if !browser.initialized {
        browser.init(a.window_x, a.window_y, a.window_w, a.window_h, net_sock_cap);
    } else {
        browser.net_sock_cap = net_sock_cap;
    }
    browser.navigate(url, true);
    render_if_capable(a);
    a.frame_counter = a.frame_counter.wrapping_add(1);
    browser.tabs[browser.active_tab].http_status as i64
}

/// Dispatches a `hybrid_input.adm` mouse/keyboard/scroll event and repaints if state changed.
#[no_mangle]
pub extern "C" fn app_dispatch_event(ctx: *mut AppContext, ev_ptr: *const AsutraInputEvent) -> i64 {
    if ctx.is_null() || ev_ptr.is_null() {
        return -1;
    }
    let a = unsafe { &mut *ctx };
    if a.abi_magic != ABANTO_ABI_MAGIC {
        return -2;
    }
    let ev = unsafe { &*ev_ptr };
    let browser = unsafe { &mut *core::ptr::addr_of_mut!(BROWSER) };
    if !browser.initialized {
        return -3;
    }
    if browser.handle_input(ev) {
        render_if_capable(a);
        a.frame_counter = a.frame_counter.wrapping_add(1);
        return 1;
    }
    0
}

#[no_mangle]
#[link_section = ".text.app_close"]
pub extern "C" fn app_close(ctx: *mut AppContext) -> i64 {
    if ctx.is_null() {
        return -1;
    }
    let a = unsafe { &mut *ctx };
    a.status_flags = 0;
    let _ = ab_console_write(
        a.console_cap.handle,
        b"[AEP:chrome] app_close() cleanly terminated Chrome sandbox.\n",
    );
    0
}
