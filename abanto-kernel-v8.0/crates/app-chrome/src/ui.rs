//! 1024x768 Chrome-Style Native Browser UI, Layout & Input Engine (`chrome.aep`)
//!
//! Strictly `#![no_std]`, zero-heap static `.bss`:
//! - 4 static tab slots (`[BrowserTab; 4]`) with per-tab Back/Forward history rings
//! - Back / Forward / Reload / Home controls, interactive Omnibox URL/search bar
//! - Quick bookmarks bar, loading/TLS/HTTP status bar, vertical scroll viewport
//! - Interactive hyperlinks (`<a href>`), `<form>`/`<input>` focus/typing/submit
//! - `hybrid_input.adm` (`AsutraInputEvent`) mouse & keyboard dispatch
//! - `asutra-gui.aui` rendering via `AsutraCommandRing` + GDI v1.0 batch helper

use abanto_abi::asutra_ring::{AsutraCommandRing, AsutraGpuCommand};
use abanto_abi::gdi::commands::{GdiBatchOp, GdiBufferCommand, GdiOp, GdiRequest};
use abanto_abi::gdi::types::{BufferHandle, GdiRect};
use abanto_abi::input_ring::{AsutraInputEvent, InputEventKind, INPUT_FLAG_ABSOLUTE};

use crate::css::apply_stylesheet;
use crate::dom::{
    DomTree, TagKind, INVALID_NODE_IDX, NODE_FLAG_HIDDEN, NODE_FLAG_PASSWORD, NODE_FLAG_SUBMIT,
    NODE_FLAG_UNDERLINE,
};
use crate::js::JsEngine;
use crate::net::{
    fetch_live_url, parse_omnibox_or_url, resolve_redirect_location, FetchMeta, ParsedUrl,
    UrlScheme, MAX_URL_BYTES,
};

pub const CHROME_WIN_W: i32 = 1024;
pub const CHROME_WIN_H: i32 = 768;

pub const MAX_TABS: usize = 4;
pub const MAX_HISTORY: usize = 8;
pub const MAX_BOOKMARKS: usize = 5;
pub const MAX_HITBOXES: usize = 96;
pub const MAX_INPUT_SLOTS: usize = 16;
pub const MAX_INPUT_LEN: usize = 96;

// Fixed geometry inside the 1024x768 Chrome window
const TAB_BAR_Y: i32 = 0;
const TAB_BAR_H: i32 = 34;
const NAV_BAR_Y: i32 = TAB_BAR_Y + TAB_BAR_H;
const NAV_BAR_H: i32 = 40;
const BOOKMARK_BAR_Y: i32 = NAV_BAR_Y + NAV_BAR_H;
const BOOKMARK_BAR_H: i32 = 28;
const STATUS_BAR_H: i32 = 26;
const VIEWPORT_Y: i32 = BOOKMARK_BAR_Y + BOOKMARK_BAR_H;
const VIEWPORT_H: i32 = CHROME_WIN_H - VIEWPORT_Y - STATUS_BAR_H;
const SCROLLBAR_W: i32 = 12;
const VIEWPORT_PAD_X: i32 = 18;
const VIEWPORT_PAD_Y: i32 = 14;
const CHAR_W_1X: i32 = 7;
const CHAR_W_2X: i32 = 14;
const LINE_H_1X: i32 = 18;
const LINE_H_2X: i32 = 30;

// Chrome color palette (ARGB)
const COL_TAB_STRIP: u32 = 0xFFDE_E1E6;
const COL_TAB_ACTIVE: u32 = 0xFFFF_FFFF;
const COL_TAB_INACTIVE: u32 = 0xFFCB_D5E1;
const COL_NAV_BG: u32 = 0xFFFF_FFFF;
const COL_OMNI_BG: u32 = 0xFFF1_F3F4;
const COL_OMNI_FOCUS: u32 = 0xFF1A_73E8;
const COL_BM_BG: u32 = 0xFFF8_FAFC;
const COL_BORDER: u32 = 0xFFCB_D5E1;
const COL_TEXT_DARK: u32 = 0xFF0F_172A;
const COL_TEXT_MUTED: u32 = 0xFF47_5569;
const COL_TLS_OK: u32 = 0xFF16_A34A;
const COL_HTTP_WARN: u32 = 0xFFD9_7706;
const COL_STATUS_BG: u32 = 0xFFE2_E8F0;
const COL_SCROLL_TRACK: u32 = 0xFFF1_F5F9;
const COL_SCROLL_THUMB: u32 = 0xFF94_A3B8;

pub const DEFAULT_HOME_HTML: &[u8] = b"<html><head><title>Abanto Chrome</title>\
<style>body{background:#ffffff;color:#0f172a}h1{color:#1a73e8}h2{color:#1e293b}p{color:#334155}.card{background:#f1f5f9;border-color:#cbd5e1;padding:10px}</style></head>\
<body><h1>Abanto Chrome v8.1</h1>\
<p id='status'>Zero-heap #![no_std] web browser via netstack.adm &amp; asutra-gui.aui.</p>\
<div class='card'><h2>Quick Search</h2>\
<form action='https://html.duckduckgo.com/html/' method='get'>\
<input type='text' name='q' placeholder='Search the web or type a URL...' value='abanto kernel'/>\
<button type='submit'>Search</button></form></div>\
<h2>Bookmarks</h2><ul>\
<li><a href='https://example.com/'>Example Domain (Live HTTPS / TLS 1.3)</a></li>\
<li><a href='abanto://chrome/docs'>Browser Architecture &amp; Sandbox Docs</a></li>\
<li><a href='abanto://chrome/net'>NetStack Driver Telemetry (id=212)</a></li>\
</ul>\
<script>document.getElementById('status').textContent='Chrome AEP8 Ready (DOM 512 + CSS3 + TLS 1.3 + H2)';</script>\
</body></html>";

const DOCS_HTML: &[u8] = b"<html><head><title>Chrome Docs</title>\
<style>body{background:#0f172a;color:#e2e8f0}h1{color:#38bdf8}h2{color:#93c5fd}p{color:#cbd5e1}a{color:#60a5fa}</style></head>\
<body><h1>Abanto Chrome Architecture</h1>\
<p>Package: abanto://apps/chrome.aep (AEP8, app_id=203)</p>\
<p>Sandbox: abanto://users/appdata/chrome/ (Zero HW / No MMIO / No DMA)</p>\
<h2>Engine Subsystems</h2><ul>\
<li>512-node fixed-arena HTML5 DOM parser with entity decoding</li>\
<li>CSS3 cascade + inline style colors, backgrounds, padding, borders</li>\
<li>256 KiB static HTTP response buffer with chunked decoding &amp; 301/302 redirects</li>\
<li>Interactive forms, hyperlinks, 4 static tabs, history &amp; vertical scroll</li>\
</ul><p><a href='abanto://chrome/home'>Back to Home</a></p></body></html>";

const NET_INFO_HTML: &[u8] = b"<html><head><title>NetStack Info</title>\
<style>body{background:#091d3a;color:#e2e8f0}h1{color:#34d399}p{color:#cbd5e1}a{color:#38bdf8}</style></head>\
<body><h1>netstack.adm (ADM8, id=212)</h1>\
<p>Transport: Dual-Stack IPv4/IPv6 | DHCPv4 | ARP/NDP | DNS/DoT (853)</p>\
<p>Security: TLS 1.3 X25519 + ML-KEM-768 + ChaCha20-Poly1305 (strict no downgrade)</p>\
<p>Protocols: HTTP/1.1 | HTTP/2 (ALPN h2) | Redirects 301/302 | Chunked Decoding</p>\
<p>Type any live URL (e.g. https://example.com/) in the address bar above.</p>\
<p><a href='abanto://chrome/home'>Back to Home</a></p></body></html>";

#[derive(Copy, Clone, Eq, PartialEq)]
pub enum HitKind {
    None = 0,
    Link,
    Button,
    Input,
}

#[derive(Copy, Clone)]
pub struct HitBox {
    pub kind: HitKind,
    pub node_idx: u16,
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
}

impl HitBox {
    pub const EMPTY: Self = Self {
        kind: HitKind::None,
        node_idx: INVALID_NODE_IDX,
        x: 0,
        y: 0,
        w: 0,
        h: 0,
    };

    #[inline]
    pub fn contains(&self, px: i32, py: i32) -> bool {
        px >= self.x && px < self.x + self.w && py >= self.y && py < self.y + self.h
    }
}

#[derive(Copy, Clone)]
pub struct InputFieldState {
    pub active: bool,
    pub node_idx: u16,
    pub form_idx: u16,
    pub len: u8,
    pub buf: [u8; MAX_INPUT_LEN],
}

impl InputFieldState {
    pub const EMPTY: Self = Self {
        active: false,
        node_idx: INVALID_NODE_IDX,
        form_idx: INVALID_NODE_IDX,
        len: 0,
        buf: [0; MAX_INPUT_LEN],
    };

    #[inline]
    pub fn bytes(&self) -> &[u8] {
        &self.buf[..(self.len as usize).min(MAX_INPUT_LEN)]
    }

    pub fn set(&mut self, s: &[u8]) {
        let n = s.len().min(MAX_INPUT_LEN);
        self.buf = [0; MAX_INPUT_LEN];
        self.buf[..n].copy_from_slice(&s[..n]);
        self.len = n as u8;
    }
}

#[derive(Copy, Clone)]
pub struct Bookmark {
    pub label: [u8; 16],
    pub label_len: u8,
    pub url: [u8; 96],
    pub url_len: u8,
}

impl Bookmark {
    pub const EMPTY: Self = Self {
        label: [0; 16],
        label_len: 0,
        url: [0; 96],
        url_len: 0,
    };

    pub fn make(label: &[u8], url: &[u8]) -> Self {
        let mut b = Self::EMPTY;
        let ll = label.len().min(16);
        b.label[..ll].copy_from_slice(&label[..ll]);
        b.label_len = ll as u8;
        let ul = url.len().min(96);
        b.url[..ul].copy_from_slice(&url[..ul]);
        b.url_len = ul as u8;
        b
    }

    pub fn label_bytes(&self) -> &[u8] {
        &self.label[..self.label_len as usize]
    }

    pub fn url_bytes(&self) -> &[u8] {
        &self.url[..self.url_len as usize]
    }
}

#[derive(Copy, Clone)]
pub struct BrowserTab {
    pub active: bool,
    pub loading: bool,
    pub title: [u8; 32],
    pub title_len: u8,
    pub url: [u8; MAX_URL_BYTES],
    pub url_len: u16,
    pub current_parsed: ParsedUrl,
    pub history: [[u8; 128]; MAX_HISTORY],
    pub history_lens: [u8; MAX_HISTORY],
    pub history_count: u8,
    pub history_pos: u8,
    pub scroll_y: i32,
    pub content_height: i32,
    pub http_status: u16,
    pub body_bytes: usize,
    pub redirects: u8,
    pub alpn_proto: u16,
    pub tls_used: bool,
    pub chunked: bool,
    pub status: [u8; 96],
    pub status_len: u8,
}

impl BrowserTab {
    pub const EMPTY: Self = Self {
        active: false,
        loading: false,
        title: [0; 32],
        title_len: 0,
        url: [0; MAX_URL_BYTES],
        url_len: 0,
        current_parsed: ParsedUrl::EMPTY,
        history: [[0; 128]; MAX_HISTORY],
        history_lens: [0; MAX_HISTORY],
        history_count: 0,
        history_pos: 0,
        scroll_y: 0,
        content_height: 0,
        http_status: 200,
        body_bytes: 0,
        redirects: 0,
        alpn_proto: 1,
        tls_used: false,
        chunked: false,
        status: [0; 96],
        status_len: 0,
    };

    pub fn set_title(&mut self, s: &[u8]) {
        let n = s.len().min(32);
        self.title = [0; 32];
        self.title[..n].copy_from_slice(&s[..n]);
        self.title_len = n as u8;
    }

    pub fn title_bytes(&self) -> &[u8] {
        &self.title[..self.title_len as usize]
    }

    pub fn set_url(&mut self, s: &[u8]) {
        let n = s.len().min(MAX_URL_BYTES);
        self.url = [0; MAX_URL_BYTES];
        self.url[..n].copy_from_slice(&s[..n]);
        self.url_len = n as u16;
    }

    pub fn url_bytes(&self) -> &[u8] {
        &self.url[..(self.url_len as usize).min(MAX_URL_BYTES)]
    }

    pub fn set_status(&mut self, s: &[u8]) {
        let n = s.len().min(96);
        self.status = [0; 96];
        self.status[..n].copy_from_slice(&s[..n]);
        self.status_len = n as u8;
    }

    pub fn status_bytes(&self) -> &[u8] {
        &self.status[..self.status_len as usize]
    }

    pub fn push_history(&mut self, url: &[u8]) {
        let n = url.len().min(128);
        if self.history_count > 0 {
            let cur = self.history_pos as usize;
            let clen = self.history_lens[cur] as usize;
            if clen == n && &self.history[cur][..n] == &url[..n] {
                return;
            }
            // Truncate forward branch when navigating from an older entry.
            self.history_count = (self.history_pos + 1).min(MAX_HISTORY as u8);
        }
        let mut idx = self.history_count as usize;
        if idx >= MAX_HISTORY {
            // Shift left by one slot.
            let mut i = 1usize;
            while i < MAX_HISTORY {
                self.history[i - 1] = self.history[i];
                self.history_lens[i - 1] = self.history_lens[i];
                i += 1;
            }
            idx = MAX_HISTORY - 1;
        }
        self.history[idx] = [0; 128];
        self.history[idx][..n].copy_from_slice(&url[..n]);
        self.history_lens[idx] = n as u8;
        self.history_count = (idx + 1) as u8;
        self.history_pos = idx as u8;
    }

    pub fn can_go_back(&self) -> bool {
        self.history_pos > 0
    }

    pub fn can_go_forward(&self) -> bool {
        self.history_count > 0 && (self.history_pos + 1) < self.history_count
    }

    pub fn clamp_scroll(&mut self) {
        let max_scroll = (self.content_height - VIEWPORT_H).max(0);
        if self.scroll_y < 0 {
            self.scroll_y = 0;
        } else if self.scroll_y > max_scroll {
            self.scroll_y = max_scroll;
        }
    }
}

pub struct ChromeBrowser {
    pub initialized: bool,
    pub tabs: [BrowserTab; MAX_TABS],
    pub active_tab: usize,
    pub bookmarks: [Bookmark; MAX_BOOKMARKS],
    pub bookmark_count: usize,
    pub omnibox: [u8; MAX_URL_BYTES],
    pub omnibox_len: usize,
    pub omnibox_focused: bool,
    pub focused_input_slot: Option<usize>,
    pub inputs: [InputFieldState; MAX_INPUT_SLOTS],
    pub input_count: usize,
    pub hitboxes: [HitBox; MAX_HITBOXES],
    pub hitbox_count: usize,
    pub dom: DomTree,
    pub js: JsEngine,
    pub cursor_x: i32,
    pub cursor_y: i32,
    pub net_sock_cap: u64,
    pub win_x: i32,
    pub win_y: i32,
    pub win_w: i32,
    pub win_h: i32,
    pub frame_seq: u64,
}

pub static mut BROWSER: ChromeBrowser = ChromeBrowser {
    initialized: false,
    tabs: [BrowserTab::EMPTY; MAX_TABS],
    active_tab: 0,
    bookmarks: [Bookmark::EMPTY; MAX_BOOKMARKS],
    bookmark_count: 0,
    omnibox: [0; MAX_URL_BYTES],
    omnibox_len: 0,
    omnibox_focused: false,
    focused_input_slot: None,
    inputs: [InputFieldState::EMPTY; MAX_INPUT_SLOTS],
    input_count: 0,
    hitboxes: [HitBox::EMPTY; MAX_HITBOXES],
    hitbox_count: 0,
    dom: DomTree::EMPTY,
    js: JsEngine::new(),
    cursor_x: 0,
    cursor_y: 0,
    net_sock_cap: 0,
    win_x: 0,
    win_y: 0,
    win_w: CHROME_WIN_W,
    win_h: CHROME_WIN_H,
    frame_seq: 0,
};

impl ChromeBrowser {
    pub fn init(&mut self, wx: i32, wy: i32, ww: u32, wh: u32, net_sock_cap: u64) {
        self.win_x = wx;
        self.win_y = wy;
        self.win_w = if ww >= 320 { ww as i32 } else { CHROME_WIN_W };
        self.win_h = if wh >= 240 { wh as i32 } else { CHROME_WIN_H };
        self.net_sock_cap = net_sock_cap;
        self.tabs = [BrowserTab::EMPTY; MAX_TABS];
        self.active_tab = 0;
        self.tabs[0].active = true;
        self.bookmarks = [
            Bookmark::make(b"Home", b"abanto://chrome/home"),
            Bookmark::make(b"Example", b"https://example.com/"),
            Bookmark::make(b"Docs", b"abanto://chrome/docs"),
            Bookmark::make(b"NetStack", b"abanto://chrome/net"),
            Bookmark::make(b"Search", b"https://html.duckduckgo.com/html/"),
        ];
        self.bookmark_count = 5;
        self.omnibox_focused = false;
        self.focused_input_slot = None;
        self.initialized = true;
        self.navigate(b"abanto://chrome/home", true);
    }

    pub fn set_omnibox(&mut self, s: &[u8]) {
        let n = s.len().min(MAX_URL_BYTES);
        self.omnibox = [0; MAX_URL_BYTES];
        self.omnibox[..n].copy_from_slice(&s[..n]);
        self.omnibox_len = n;
    }

    pub fn navigate(&mut self, raw_input: &[u8], record_history: bool) {
        let Some(parsed) = parse_omnibox_or_url(raw_input) else {
            return;
        };
        let mut canonical = [0u8; MAX_URL_BYTES];
        let clen = parsed.format_into(&mut canonical);
        let at = self.active_tab.min(MAX_TABS - 1);

        self.tabs[at].active = true;
        self.tabs[at].loading = true;
        self.tabs[at].scroll_y = 0;
        self.tabs[at].current_parsed = parsed;
        self.tabs[at].set_url(&canonical[..clen]);
        self.tabs[at].set_status(b"Loading...");
        self.set_omnibox(&canonical[..clen]);
        self.omnibox_focused = false;
        self.focused_input_slot = None;

        if parsed.scheme == UrlScheme::AbantoInternal {
            let html = match parsed.path_bytes() {
                p if p.starts_with(b"/docs") || parsed.host_bytes() == b"docs" => DOCS_HTML,
                p if p.starts_with(b"/net") || parsed.host_bytes() == b"net" => NET_INFO_HTML,
                _ => DEFAULT_HOME_HTML,
            };
            self.load_html_into_dom(html);
            let title_copy = self.dom.title;
            let tlen = self.dom.title_len as usize;
            self.tabs[at].set_title(if tlen > 0 { &title_copy[..tlen] } else { b"Abanto Chrome" as &[u8] });
            self.tabs[at].http_status = 200;
            self.tabs[at].body_bytes = html.len();
            self.tabs[at].redirects = 0;
            self.tabs[at].tls_used = false;
            self.tabs[at].chunked = false;
            self.tabs[at].alpn_proto = 1;
            self.tabs[at].set_status(b"Internal page | DOM 512 + CSS3 + JS ready");
        } else {
            match fetch_live_url(self.net_sock_cap, &parsed) {
                Ok((meta, body)) => {
                    self.apply_live_response(at, &meta, body);
                }
                Err(err) => {
                    self.render_offline_error_page(at, &parsed, err.label());
                }
            }
        }

        self.tabs[at].loading = false;
        self.rebuild_input_slots();
        self.layout_measure();
        if record_history {
            let mut ucopy = [0u8; MAX_URL_BYTES];
            let ulen = self.tabs[at].url_len as usize;
            ucopy[..ulen].copy_from_slice(&self.tabs[at].url[..ulen]);
            self.tabs[at].push_history(&ucopy[..ulen]);
        }
    }

    fn apply_live_response(&mut self, at: usize, meta: &FetchMeta, body: &[u8]) {
        self.load_html_into_dom(body);
        let title_copy = self.dom.title;
        let tlen = self.dom.title_len as usize;
        if tlen > 0 {
            self.tabs[at].set_title(&title_copy[..tlen]);
        } else {
            self.tabs[at].set_title(meta.final_url.host_bytes());
        }
        let mut final_buf = [0u8; MAX_URL_BYTES];
        let flen = meta.final_url.format_into(&mut final_buf);
        self.tabs[at].current_parsed = meta.final_url;
        self.tabs[at].set_url(&final_buf[..flen]);
        self.set_omnibox(&final_buf[..flen]);
        self.tabs[at].http_status = meta.http_status;
        self.tabs[at].body_bytes = meta.body_len;
        self.tabs[at].redirects = meta.redirects;
        self.tabs[at].alpn_proto = meta.alpn_proto;
        self.tabs[at].tls_used = meta.tls_used;
        self.tabs[at].chunked = meta.chunked;

        let mut sb = [0u8; 96];
        let mut o = 0usize;
        o += put_u32(&mut sb[o..], meta.http_status as u32);
        o += put_bytes(&mut sb[o..], if meta.tls_used { b" | TLS1.3 " as &[u8] } else { b" | HTTP " as &[u8] });
        o += put_bytes(&mut sb[o..], if meta.alpn_proto == 2 { b"h2" as &[u8] } else { b"1.1" as &[u8] });
        o += put_bytes(&mut sb[o..], b" | ");
        o += put_u32(&mut sb[o..], meta.body_len as u32);
        o += put_bytes(&mut sb[o..], b"B");
        if meta.redirects > 0 {
            o += put_bytes(&mut sb[o..], b" | ");
            o += put_u32(&mut sb[o..], meta.redirects as u32);
            o += put_bytes(&mut sb[o..], b" redir");
        }
        if meta.chunked {
            o += put_bytes(&mut sb[o..], b" | chunked");
        }
        self.tabs[at].set_status(&sb[..o]);
    }

    fn render_offline_error_page(&mut self, at: usize, url: &ParsedUrl, reason: &[u8]) {
        let mut html = [0u8; 512];
        let mut o = 0usize;
        o += put_bytes(
            &mut html[o..],
            b"<html><head><title>Connection Status</title>\
<style>body{background:#fff7ed;color:#1e293b}h1{color:#c2410c}p{color:#334155}</style></head>\
<body><h1>Unable to Load Live Page</h1><p>Host: ",
        );
        o += put_bytes(&mut html[o..], url.host_bytes());
        o += put_bytes(&mut html[o..], b"</p><p>Reason: ");
        o += put_bytes(&mut html[o..], reason);
        o += put_bytes(
            &mut html[o..],
            b"</p><p>Grant NetSocketEndpoint to route live DNS + TLS 1.3 + HTTP through netstack.adm (id=212).</p>\
<p><a href='abanto://chrome/home'>Return to Abanto Chrome Home</a></p></body></html>",
        );
        self.load_html_into_dom(&html[..o]);
        self.tabs[at].set_title(b"Offline / Error");
        self.tabs[at].http_status = 0;
        self.tabs[at].body_bytes = 0;
        self.tabs[at].redirects = 0;
        self.tabs[at].tls_used = url.tls;
        self.tabs[at].chunked = false;
        self.tabs[at].set_status(reason);
    }

    fn load_html_into_dom(&mut self, html: &[u8]) {
        self.dom.parse_html(html);
        apply_stylesheet(&mut self.dom);
        self.js.eval_dom_scripts(&mut self.dom);
    }

    fn rebuild_input_slots(&mut self) {
        self.inputs = [InputFieldState::EMPTY; MAX_INPUT_SLOTS];
        self.input_count = 0;
        let mut i = 0usize;
        while i < self.dom.count && self.input_count < MAX_INPUT_SLOTS {
            let n = &self.dom.nodes[i];
            if n.active
                && n.tag == TagKind::Input
                && (n.flags & NODE_FLAG_HIDDEN) == 0
                && (n.flags & NODE_FLAG_SUBMIT) == 0
            {
                let slot = self.input_count;
                self.inputs[slot].active = true;
                self.inputs[slot].node_idx = i as u16;
                self.inputs[slot].form_idx = n.form_idx;
                let mut val_copy = [0u8; MAX_INPUT_LEN];
                let vl = self.dom.node_value(i).len().min(MAX_INPUT_LEN);
                if vl > 0 {
                    val_copy[..vl].copy_from_slice(&self.dom.node_value(i)[..vl]);
                    self.inputs[slot].set(&val_copy[..vl]);
                }
                self.input_count += 1;
            }
            i += 1;
        }
    }

    fn find_input_slot(&self, node_idx: usize) -> Option<usize> {
        let mut i = 0usize;
        while i < self.input_count {
            if self.inputs[i].active && self.inputs[i].node_idx as usize == node_idx {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    fn submit_form(&mut self, form_idx: u16) {
        let at = self.active_tab.min(MAX_TABS - 1);
        let base_url = self.tabs[at].current_parsed;
        let mut action_buf = [0u8; MAX_URL_BYTES];
        let mut o = 0usize;

        if form_idx != INVALID_NODE_IDX && (form_idx as usize) < self.dom.count {
            let action = self.dom.node_href(form_idx as usize);
            if !action.is_empty() {
                if let Some(resolved) = resolve_redirect_location(&base_url, action) {
                    o = resolved.format_into(&mut action_buf);
                } else {
                    o = put_bytes(&mut action_buf, action);
                }
            }
        }
        if o == 0 {
            o = base_url.format_into(&mut action_buf);
        }

        // Append GET query parameters from matching form inputs.
        let mut has_q = action_buf[..o].contains(&b'?');
        let mut s = 0usize;
        while s < self.input_count {
            if self.inputs[s].active && self.inputs[s].form_idx == form_idx {
                let nidx = self.inputs[s].node_idx as usize;
                let name = self.dom.node_name(nidx);
                if !name.is_empty() {
                    if o < action_buf.len() {
                        action_buf[o] = if has_q { b'&' } else { b'?' };
                        o += 1;
                        has_q = true;
                    }
                    o += put_url_encoded(&mut action_buf[o..], name);
                    if o < action_buf.len() {
                        action_buf[o] = b'=';
                        o += 1;
                    }
                    o += put_url_encoded(&mut action_buf[o..], self.inputs[s].bytes());
                }
            }
            s += 1;
        }
        self.navigate(&action_buf[..o], true);
    }

    /// Computes vertical content height (without emitting GPU commands).
    pub fn layout_measure(&mut self) {
        let mut dummy: Option<&AsutraCommandRing> = None;
        self.render_page_pass(&mut dummy, 0, 0, false);
        self.tabs[self.active_tab].clamp_scroll();
    }

    /// Processes a single `hybrid_input.adm` event (`MouseMove`, `MouseButton`, `MouseScroll`, `KeyPress`).
    /// Returns `true` if the browser state changed and a repaint should be submitted.
    pub fn handle_input(&mut self, ev: &AsutraInputEvent) -> bool {
        let kind = ev.kind;
        if kind == InputEventKind::MouseMove as u16 {
            if ev._pad == INPUT_FLAG_ABSOLUTE {
                self.cursor_x = ev.dx as i32;
                self.cursor_y = ev.dy as i32;
            } else {
                self.cursor_x = (self.cursor_x + ev.dx as i32).clamp(0, self.win_w);
                self.cursor_y = (self.cursor_y + ev.dy as i32).clamp(0, self.win_h);
            }
            return false;
        }
        if kind == InputEventKind::MouseScroll as u16 {
            let at = self.active_tab;
            self.tabs[at].scroll_y -= (ev.wheel as i32) * 48;
            self.tabs[at].clamp_scroll();
            return true;
        }
        if kind == InputEventKind::MouseButton as u16 {
            if ev._pad == INPUT_FLAG_ABSOLUTE {
                self.cursor_x = ev.dx as i32;
                self.cursor_y = ev.dy as i32;
            }
            if (ev.buttons & 1) != 0 {
                let lx = self.cursor_x - self.win_x;
                let ly = self.cursor_y - self.win_y;
                return self.handle_click(lx, ly);
            }
            return false;
        }
        if kind == InputEventKind::KeyPress as u16 {
            return self.handle_key(ev.hid_usage, ev.ascii);
        }
        false
    }

    pub fn handle_click(&mut self, lx: i32, ly: i32) -> bool {
        // 1. Tab strip (4 static tab slots + '+' button)
        if ly >= TAB_BAR_Y && ly < TAB_BAR_Y + TAB_BAR_H {
            let tab_w = ((self.win_w - 60) / (MAX_TABS as i32)).clamp(120, 220);
            let mut i = 0usize;
            while i < MAX_TABS {
                let tx = 8 + (i as i32) * (tab_w + 4);
                if self.tabs[i].active && lx >= tx && lx < tx + tab_w {
                    if lx >= tx + tab_w - 22 {
                        // Close tab button (keep at least 1 active tab)
                        let active_cnt = self.tabs.iter().filter(|t| t.active).count();
                        if active_cnt > 1 {
                            self.tabs[i].active = false;
                            if self.active_tab == i {
                                for j in 0..MAX_TABS {
                                    if self.tabs[j].active {
                                        self.active_tab = j;
                                        let mut ub = [0u8; MAX_URL_BYTES];
                                        let ul = self.tabs[j].url_len as usize;
                                        ub[..ul].copy_from_slice(&self.tabs[j].url[..ul]);
                                        self.navigate(&ub[..ul], false);
                                        break;
                                    }
                                }
                            }
                        }
                        return true;
                    }
                    self.active_tab = i;
                    let mut ub = [0u8; MAX_URL_BYTES];
                    let ul = self.tabs[i].url_len as usize;
                    ub[..ul].copy_from_slice(&self.tabs[i].url[..ul]);
                    self.navigate(&ub[..ul], false);
                    return true;
                }
                i += 1;
            }
            let plus_x = 8 + (MAX_TABS as i32) * (tab_w + 4);
            if lx >= plus_x && lx < plus_x + 30 {
                for j in 0..MAX_TABS {
                    if !self.tabs[j].active {
                        self.tabs[j] = BrowserTab::EMPTY;
                        self.tabs[j].active = true;
                        self.active_tab = j;
                        self.navigate(b"abanto://chrome/home", true);
                        return true;
                    }
                }
            }
            return true;
        }

        // 2. Navigation bar (Back, Forward, Reload, Home, Omnibox, Go)
        if ly >= NAV_BAR_Y && ly < NAV_BAR_Y + NAV_BAR_H {
            if lx >= 8 && lx < 36 {
                // Back
                let at = self.active_tab;
                if self.tabs[at].can_go_back() {
                    self.tabs[at].history_pos -= 1;
                    let pos = self.tabs[at].history_pos as usize;
                    let mut ub = [0u8; 128];
                    let ul = self.tabs[at].history_lens[pos] as usize;
                    ub[..ul].copy_from_slice(&self.tabs[at].history[pos][..ul]);
                    self.navigate(&ub[..ul], false);
                }
                return true;
            }
            if lx >= 40 && lx < 68 {
                // Forward
                let at = self.active_tab;
                if self.tabs[at].can_go_forward() {
                    self.tabs[at].history_pos += 1;
                    let pos = self.tabs[at].history_pos as usize;
                    let mut ub = [0u8; 128];
                    let ul = self.tabs[at].history_lens[pos] as usize;
                    ub[..ul].copy_from_slice(&self.tabs[at].history[pos][..ul]);
                    self.navigate(&ub[..ul], false);
                }
                return true;
            }
            if lx >= 72 && lx < 100 {
                // Reload
                let at = self.active_tab;
                let mut ub = [0u8; MAX_URL_BYTES];
                let ul = self.tabs[at].url_len as usize;
                ub[..ul].copy_from_slice(&self.tabs[at].url[..ul]);
                self.navigate(&ub[..ul], false);
                return true;
            }
            if lx >= 104 && lx < 132 {
                // Home
                self.navigate(b"abanto://chrome/home", true);
                return true;
            }
            let omni_x = 140;
            let go_w = 50;
            let omni_w = (self.win_w - omni_x - go_w - 18).max(160);
            if lx >= omni_x && lx < omni_x + omni_w {
                self.omnibox_focused = true;
                self.focused_input_slot = None;
                return true;
            }
            if lx >= omni_x + omni_w + 6 && lx < omni_x + omni_w + 6 + go_w {
                let mut ub = [0u8; MAX_URL_BYTES];
                let ul = self.omnibox_len;
                ub[..ul].copy_from_slice(&self.omnibox[..ul]);
                self.navigate(&ub[..ul], true);
                return true;
            }
            return true;
        }

        // 3. Quick bookmarks bar
        if ly >= BOOKMARK_BAR_Y && ly < BOOKMARK_BAR_Y + BOOKMARK_BAR_H {
            let mut bx = 10;
            let mut i = 0usize;
            while i < self.bookmark_count {
                let bw = ((self.bookmarks[i].label_len as i32) * CHAR_W_1X + 20).max(74);
                if lx >= bx && lx < bx + bw {
                    let mut ub = [0u8; 96];
                    let ul = self.bookmarks[i].url_len as usize;
                    ub[..ul].copy_from_slice(&self.bookmarks[i].url[..ul]);
                    self.navigate(&ub[..ul], true);
                    return true;
                }
                bx += bw + 6;
                i += 1;
            }
            return true;
        }

        // 4. Viewport scrollbar click
        if ly >= VIEWPORT_Y && ly < VIEWPORT_Y + VIEWPORT_H {
            if lx >= self.win_w - SCROLLBAR_W {
                let at = self.active_tab;
                let max_scroll = (self.tabs[at].content_height - VIEWPORT_H).max(0);
                if max_scroll > 0 {
                    let rel = (ly - VIEWPORT_Y).clamp(0, VIEWPORT_H);
                    self.tabs[at].scroll_y = (rel * max_scroll) / VIEWPORT_H.max(1);
                    self.tabs[at].clamp_scroll();
                }
                return true;
            }
        }

        // 5. DOM hitboxes (hyperlinks, buttons, form inputs)
        self.omnibox_focused = false;
        self.focused_input_slot = None;
        let mut h = 0usize;
        while h < self.hitbox_count {
            let hb = self.hitboxes[h];
            if hb.contains(lx, ly) {
                let nidx = hb.node_idx as usize;
                match hb.kind {
                    HitKind::Link => {
                        let href = self.dom.node_href(nidx);
                        if !href.is_empty() {
                            let base = self.tabs[self.active_tab].current_parsed;
                            let mut target = [0u8; MAX_URL_BYTES];
                            let tlen = if let Some(r) = resolve_redirect_location(&base, href) {
                                r.format_into(&mut target)
                            } else {
                                put_bytes(&mut target, href)
                            };
                            self.navigate(&target[..tlen], true);
                        }
                        return true;
                    }
                    HitKind::Input => {
                        self.focused_input_slot = self.find_input_slot(nidx);
                        return true;
                    }
                    HitKind::Button => {
                        let fidx = self.dom.nodes[nidx].form_idx;
                        if fidx != INVALID_NODE_IDX || (self.dom.nodes[nidx].flags & NODE_FLAG_SUBMIT) != 0 {
                            self.submit_form(fidx);
                        }
                        return true;
                    }
                    HitKind::None => {}
                }
            }
            h += 1;
        }
        true
    }

    pub fn handle_key(&mut self, hid_usage: u16, ascii: u8) -> bool {
        // HID arrows & PageUp/PageDown
        match hid_usage {
            0x52 => {
                // Up arrow
                let at = self.active_tab;
                self.tabs[at].scroll_y -= 36;
                self.tabs[at].clamp_scroll();
                return true;
            }
            0x51 => {
                // Down arrow
                let at = self.active_tab;
                self.tabs[at].scroll_y += 36;
                self.tabs[at].clamp_scroll();
                return true;
            }
            0x4B => {
                // PageUp
                let at = self.active_tab;
                self.tabs[at].scroll_y -= VIEWPORT_H - 40;
                self.tabs[at].clamp_scroll();
                return true;
            }
            0x4E => {
                // PageDown
                let at = self.active_tab;
                self.tabs[at].scroll_y += VIEWPORT_H - 40;
                self.tabs[at].clamp_scroll();
                return true;
            }
            _ => {}
        }

        if self.omnibox_focused {
            if ascii == 0x08 || hid_usage == 0x2A {
                if self.omnibox_len > 0 {
                    self.omnibox_len -= 1;
                }
                return true;
            }
            if ascii == b'\n' || ascii == b'\r' || hid_usage == 0x28 {
                let mut ub = [0u8; MAX_URL_BYTES];
                let ul = self.omnibox_len;
                ub[..ul].copy_from_slice(&self.omnibox[..ul]);
                self.navigate(&ub[..ul], true);
                return true;
            }
            if ascii == 0x1B || hid_usage == 0x29 {
                self.omnibox_focused = false;
                return true;
            }
            if (0x20..0x7F).contains(&ascii) && self.omnibox_len < MAX_URL_BYTES {
                self.omnibox[self.omnibox_len] = ascii;
                self.omnibox_len += 1;
                return true;
            }
            return false;
        }

        if let Some(slot) = self.focused_input_slot {
            if slot < self.input_count && self.inputs[slot].active {
                if ascii == 0x08 || hid_usage == 0x2A {
                    if self.inputs[slot].len > 0 {
                        self.inputs[slot].len -= 1;
                    }
                    return true;
                }
                if ascii == b'\n' || ascii == b'\r' || hid_usage == 0x28 {
                    let fidx = self.inputs[slot].form_idx;
                    self.submit_form(fidx);
                    return true;
                }
                if ascii == 0x1B || hid_usage == 0x29 {
                    self.focused_input_slot = None;
                    return true;
                }
                if (0x20..0x7F).contains(&ascii) && (self.inputs[slot].len as usize) < MAX_INPUT_LEN {
                    let l = self.inputs[slot].len as usize;
                    self.inputs[slot].buf[l] = ascii;
                    self.inputs[slot].len += 1;
                    return true;
                }
            }
        }
        false
    }

    /// Renders the complete 1024x768 Chrome window into `AsutraCommandRing`.
    pub fn render_to_ring(&mut self, ring: &AsutraCommandRing) {
        let wx = self.win_x;
        let wy = self.win_y;
        let ww = self.win_w;
        let at = self.active_tab.min(MAX_TABS - 1);

        // 1. Tab strip
        let _ = ring.try_push(&AsutraGpuCommand::draw_spatial_panel(
            wx,
            wy + TAB_BAR_Y,
            ww as u32,
            TAB_BAR_H as u32,
            COL_TAB_STRIP,
            COL_BORDER,
            0,
            6,
            255,
        ));
        let tab_w = ((ww - 60) / (MAX_TABS as i32)).clamp(120, 220);
        let mut i = 0usize;
        while i < MAX_TABS {
            if self.tabs[i].active {
                let tx = wx + 8 + (i as i32) * (tab_w + 4);
                let bg = if i == at { COL_TAB_ACTIVE } else { COL_TAB_INACTIVE };
                let _ = ring.try_push(&AsutraGpuCommand::draw_spatial_panel(
                    tx,
                    wy + 6,
                    tab_w as u32,
                    28,
                    bg,
                    COL_BORDER,
                    0,
                    6,
                    255,
                ));
                let title = self.tabs[i].title_bytes();
                let show = if title.is_empty() { b"New Tab" as &[u8] } else { title };
                let max_ch = ((tab_w - 30) / CHAR_W_1X).max(4) as usize;
                let _ = ring.try_push(&AsutraGpuCommand::draw_text(
                    tx + 10,
                    wy + 14,
                    COL_TEXT_DARK,
                    1,
                    &show[..show.len().min(max_ch)],
                ));
                let _ = ring.try_push(&AsutraGpuCommand::draw_text(
                    tx + tab_w - 16,
                    wy + 14,
                    COL_TEXT_MUTED,
                    1,
                    b"x",
                ));
            }
            i += 1;
        }
        let plus_x = wx + 8 + (MAX_TABS as i32) * (tab_w + 4);
        let _ = ring.try_push(&AsutraGpuCommand::draw_spatial_panel(
            plus_x,
            wy + 8,
            26,
            22,
            COL_TAB_INACTIVE,
            COL_BORDER,
            0,
            4,
            255,
        ));
        let _ = ring.try_push(&AsutraGpuCommand::draw_text(
            plus_x + 9,
            wy + 13,
            COL_TEXT_DARK,
            1,
            b"+",
        ));

        // 2. Navigation bar (Back, Forward, Reload, Home, Omnibox, Go)
        let ny = wy + NAV_BAR_Y;
        let _ = ring.try_push(&AsutraGpuCommand::draw_spatial_panel(
            wx,
            ny,
            ww as u32,
            NAV_BAR_H as u32,
            COL_NAV_BG,
            COL_BORDER,
            0,
            0,
            255,
        ));
        let back_fg = if self.tabs[at].can_go_back() { COL_TEXT_DARK } else { 0xFF94_A3B8 };
        let fwd_fg = if self.tabs[at].can_go_forward() { COL_TEXT_DARK } else { 0xFF94_A3B8 };
        draw_nav_btn(ring, wx + 8, ny + 7, 28, 26, b"<", back_fg);
        draw_nav_btn(ring, wx + 40, ny + 7, 28, 26, b">", fwd_fg);
        draw_nav_btn(ring, wx + 72, ny + 7, 28, 26, b"R", COL_TEXT_DARK);
        draw_nav_btn(ring, wx + 104, ny + 7, 28, 26, b"H", COL_TEXT_DARK);

        let omni_x = wx + 140;
        let go_w = 50;
        let omni_w = (ww - 140 - go_w - 18).max(160);
        let omni_border = if self.omnibox_focused { COL_OMNI_FOCUS } else { COL_BORDER };
        let _ = ring.try_push(&AsutraGpuCommand::draw_spatial_panel(
            omni_x,
            ny + 6,
            omni_w as u32,
            28,
            COL_OMNI_BG,
            omni_border,
            0,
            12,
            255,
        ));
        let badge = if self.tabs[at].tls_used { b"[TLS]" } else { b"[WEB]" };
        let badge_col = if self.tabs[at].tls_used { COL_TLS_OK } else { COL_HTTP_WARN };
        let _ = ring.try_push(&AsutraGpuCommand::draw_text(
            omni_x + 10,
            ny + 14,
            badge_col,
            1,
            badge,
        ));
        let omni_max = ((omni_w - 64) / CHAR_W_1X).max(8) as usize;
        let omni_slice = &self.omnibox[..self.omnibox_len.min(omni_max)];
        let _ = ring.try_push(&AsutraGpuCommand::draw_text(
            omni_x + 52,
            ny + 14,
            COL_TEXT_DARK,
            1,
            omni_slice,
        ));
        let _ = ring.try_push(&AsutraGpuCommand::draw_spatial_panel(
            omni_x + omni_w + 6,
            ny + 7,
            go_w as u32,
            26,
            COL_OMNI_FOCUS,
            COL_OMNI_FOCUS,
            0,
            6,
            255,
        ));
        let _ = ring.try_push(&AsutraGpuCommand::draw_text(
            omni_x + omni_w + 22,
            ny + 14,
            0xFFFF_FFFF,
            1,
            b"Go",
        ));

        // 3. Quick bookmarks bar
        let by = wy + BOOKMARK_BAR_Y;
        let _ = ring.try_push(&AsutraGpuCommand::draw_spatial_panel(
            wx,
            by,
            ww as u32,
            BOOKMARK_BAR_H as u32,
            COL_BM_BG,
            COL_BORDER,
            0,
            0,
            255,
        ));
        let mut bx = wx + 10;
        let mut bi = 0usize;
        while bi < self.bookmark_count {
            let lbl = self.bookmarks[bi].label_bytes();
            let bw = ((lbl.len() as i32) * CHAR_W_1X + 20).max(74);
            let _ = ring.try_push(&AsutraGpuCommand::draw_spatial_panel(
                bx,
                by + 4,
                bw as u32,
                20,
                0xFFE2_E8F0,
                COL_BORDER,
                0,
                4,
                255,
            ));
            let _ = ring.try_push(&AsutraGpuCommand::draw_text(
                bx + 10,
                by + 9,
                COL_TEXT_DARK,
                1,
                lbl,
            ));
            bx += bw + 6;
            bi += 1;
        }

        // 4. Document viewport background + layout/render pass
        let _ = ring.try_push(&AsutraGpuCommand::draw_spatial_panel(
            wx,
            wy + VIEWPORT_Y,
            ww as u32,
            VIEWPORT_H as u32,
            self.dom.bg_argb,
            COL_BORDER,
            0,
            0,
            255,
        ));
        let mut ring_opt = Some(ring);
        self.render_page_pass(&mut ring_opt, wx, wy, true);

        // 5. Vertical scrollbar
        let sbx = wx + ww - SCROLLBAR_W;
        let _ = ring.try_push(&AsutraGpuCommand::draw_spatial_panel(
            sbx,
            wy + VIEWPORT_Y,
            SCROLLBAR_W as u32,
            VIEWPORT_H as u32,
            COL_SCROLL_TRACK,
            COL_BORDER,
            0,
            0,
            255,
        ));
        let content_h = self.tabs[at].content_height.max(VIEWPORT_H);
        let thumb_h = ((VIEWPORT_H * VIEWPORT_H) / content_h).clamp(24, VIEWPORT_H);
        let max_scroll = (content_h - VIEWPORT_H).max(1);
        let thumb_y = wy
            + VIEWPORT_Y
            + ((self.tabs[at].scroll_y * (VIEWPORT_H - thumb_h)) / max_scroll)
                .clamp(0, VIEWPORT_H - thumb_h);
        let _ = ring.try_push(&AsutraGpuCommand::draw_spatial_panel(
            sbx + 2,
            thumb_y,
            (SCROLLBAR_W - 4) as u32,
            thumb_h as u32,
            COL_SCROLL_THUMB,
            COL_SCROLL_THUMB,
            0,
            4,
            255,
        ));

        // 6. Loading / status bar
        let sy = wy + CHROME_WIN_H - STATUS_BAR_H;
        let _ = ring.try_push(&AsutraGpuCommand::draw_spatial_panel(
            wx,
            sy,
            ww as u32,
            STATUS_BAR_H as u32,
            COL_STATUS_BG,
            COL_BORDER,
            0,
            0,
            255,
        ));
        let mut st_line = [0u8; 92];
        let mut o = 0usize;
        o += put_bytes(&mut st_line[o..], self.tabs[at].status_bytes());
        o += put_bytes(&mut st_line[o..], b" | DOM:");
        o += put_u32(&mut st_line[o..], self.dom.count as u32);
        let _ = ring.try_push(&AsutraGpuCommand::draw_text(
            wx + 10,
            sy + 8,
            COL_TEXT_MUTED,
            1,
            &st_line[..o],
        ));

        self.frame_seq = self.frame_seq.wrapping_add(1);
        let _ = ring.try_push(&AsutraGpuCommand::present_flip(self.frame_seq));
    }

    fn render_page_pass(
        &mut self,
        ring_opt: &mut Option<&AsutraCommandRing>,
        wx: i32,
        wy: i32,
        emit_hitboxes: bool,
    ) {
        if emit_hitboxes {
            self.hitboxes = [HitBox::EMPTY; MAX_HITBOXES];
            self.hitbox_count = 0;
        }
        let at = self.active_tab.min(MAX_TABS - 1);
        let scroll_y = self.tabs[at].scroll_y;
        let max_w = (self.win_w - VIEWPORT_PAD_X * 2 - SCROLLBAR_W).max(120);
        let mut cur_y = VIEWPORT_PAD_Y;

        let mut i = 0usize;
        while i < self.dom.count {
            let node = self.dom.nodes[i];
            if !node.active || (node.flags & NODE_FLAG_HIDDEN) != 0 {
                i += 1;
                continue;
            }
            let indent = (node.depth as i32 * 8).min(64);
            let draw_x = VIEWPORT_PAD_X + indent;
            let avail_w = (max_w - indent).max(80);
            let scale = if node.font_scale >= 2 { 2 } else { 1 };
            let char_w = if scale == 2 { CHAR_W_2X } else { CHAR_W_1X };
            let line_h = if scale == 2 { LINE_H_2X } else { LINE_H_1X };
            let pad = node.padding_px as i32;

            match node.tag {
                TagKind::Br => {
                    cur_y += line_h / 2;
                    i += 1;
                    continue;
                }
                TagKind::Hr => {
                    cur_y += 6;
                    let vy = cur_y - scroll_y;
                    if let Some(ring) = ring_opt.as_deref() {
                        if vy >= 0 && vy < VIEWPORT_H {
                            let _ = ring.try_push(&AsutraGpuCommand::draw_spatial_panel(
                                wx + draw_x,
                                wy + VIEWPORT_Y + vy,
                                avail_w as u32,
                                2,
                                if node.border_argb != 0 { node.border_argb } else { COL_BORDER },
                                COL_BORDER,
                                0,
                                0,
                                255,
                            ));
                        }
                    }
                    cur_y += 8;
                    i += 1;
                    continue;
                }
                TagKind::Input => {
                    let iw = avail_w.min(340);
                    let ih = 28;
                    let vy = cur_y - scroll_y;
                    let is_focused = self.find_input_slot(i) == self.focused_input_slot
                        && self.focused_input_slot.is_some();
                    if let Some(ring) = ring_opt.as_deref() {
                        if vy + ih >= 0 && vy < VIEWPORT_H {
                            let bcol = if is_focused { COL_OMNI_FOCUS } else { node.border_argb };
                            let _ = ring.try_push(&AsutraGpuCommand::draw_spatial_panel(
                                wx + draw_x,
                                wy + VIEWPORT_Y + vy,
                                iw as u32,
                                ih as u32,
                                if node.bg_argb != 0 { node.bg_argb } else { 0xFFF8_FAFC },
                                if bcol != 0 { bcol } else { COL_BORDER },
                                0,
                                4,
                                255,
                            ));
                            let mut disp = [0u8; MAX_INPUT_LEN];
                            let dlen = if let Some(slot) = self.find_input_slot(i) {
                                let src = self.inputs[slot].bytes();
                                if !src.is_empty() {
                                    if (node.flags & NODE_FLAG_PASSWORD) != 0 {
                                        let n = src.len().min(MAX_INPUT_LEN);
                                        for k in 0..n {
                                            disp[k] = b'*';
                                        }
                                        n
                                    } else {
                                        put_bytes(&mut disp, src)
                                    }
                                } else {
                                    put_bytes(&mut disp, self.dom.node_placeholder(i))
                                }
                            } else {
                                put_bytes(&mut disp, self.dom.node_placeholder(i))
                            };
                            let max_ch = ((iw - 14) / CHAR_W_1X).max(4) as usize;
                            let _ = ring.try_push(&AsutraGpuCommand::draw_text(
                                wx + draw_x + 8,
                                wy + VIEWPORT_Y + vy + 8,
                                node.fg_argb,
                                1,
                                &disp[..dlen.min(max_ch)],
                            ));
                        }
                    }
                    if emit_hitboxes && self.hitbox_count < MAX_HITBOXES && vy + ih >= 0 && vy < VIEWPORT_H {
                        self.hitboxes[self.hitbox_count] = HitBox {
                            kind: HitKind::Input,
                            node_idx: i as u16,
                            x: draw_x,
                            y: VIEWPORT_Y + vy,
                            w: iw,
                            h: ih,
                        };
                        self.hitbox_count += 1;
                    }
                    cur_y += ih + 8;
                    i += 1;
                    continue;
                }
                TagKind::Button => {
                    let lbl = self.dom.node_text(i);
                    let show = if lbl.is_empty() { b"Submit" as &[u8] } else { lbl };
                    let bw = ((show.len() as i32) * CHAR_W_1X + pad * 2 + 12).clamp(64, avail_w);
                    let bh = 28;
                    let vy = cur_y - scroll_y;
                    if let Some(ring) = ring_opt.as_deref() {
                        if vy + bh >= 0 && vy < VIEWPORT_H {
                            let _ = ring.try_push(&AsutraGpuCommand::draw_spatial_panel(
                                wx + draw_x,
                                wy + VIEWPORT_Y + vy,
                                bw as u32,
                                bh as u32,
                                if node.bg_argb != 0 { node.bg_argb } else { COL_OMNI_FOCUS },
                                COL_OMNI_FOCUS,
                                0,
                                5,
                                255,
                            ));
                            let _ = ring.try_push(&AsutraGpuCommand::draw_text(
                                wx + draw_x + pad + 4,
                                wy + VIEWPORT_Y + vy + 8,
                                node.fg_argb,
                                1,
                                show,
                            ));
                        }
                    }
                    if emit_hitboxes && self.hitbox_count < MAX_HITBOXES && vy + bh >= 0 && vy < VIEWPORT_H {
                        self.hitboxes[self.hitbox_count] = HitBox {
                            kind: HitKind::Button,
                            node_idx: i as u16,
                            x: draw_x,
                            y: VIEWPORT_Y + vy,
                            w: bw,
                            h: bh,
                        };
                        self.hitbox_count += 1;
                    }
                    cur_y += bh + 8;
                    i += 1;
                    continue;
                }
                _ => {}
            }

            let text = self.dom.node_text(i);
            if text.is_empty() {
                if node.bg_argb != 0 && (node.tag == TagKind::Div || node.tag == TagKind::Section) {
                    cur_y += pad.max(4);
                }
                i += 1;
                continue;
            }

            // Optional background box for styled div/span/pre/code/cards
            let start_y = cur_y;
            let prefix_len = if node.tag == TagKind::Li {
                if node.list_index > 0 { 4 } else { 2 }
            } else {
                0
            };
            let cols = ((avail_w - pad * 2) / char_w).max(12) as usize;
            let mut off = 0usize;
            let mut first_line = true;
            while off < text.len() {
                let take = wrap_line_len(&text[off..], cols.saturating_sub(if first_line { prefix_len } else { 0 }));
                let line = &text[off..off + take];
                let vy = cur_y - scroll_y;
                if let Some(ring) = ring_opt.as_deref() {
                    if vy + line_h >= 0 && vy < VIEWPORT_H {
                        if node.bg_argb != 0 {
                            let _ = ring.try_push(&AsutraGpuCommand::draw_spatial_panel(
                                wx + draw_x,
                                wy + VIEWPORT_Y + vy,
                                avail_w as u32,
                                (line_h + 2) as u32,
                                node.bg_argb,
                                if node.border_argb != 0 { node.border_argb } else { node.bg_argb },
                                0,
                                3,
                                255,
                            ));
                        }
                        let mut rendered = [0u8; 92];
                        let mut rl = 0usize;
                        if first_line && node.tag == TagKind::Li {
                            if node.list_index > 0 {
                                rl += put_u32(&mut rendered[rl..], node.list_index as u32);
                                rl += put_bytes(&mut rendered[rl..], b". ");
                            } else {
                                rl += put_bytes(&mut rendered[rl..], b"* ");
                            }
                        }
                        rl += put_bytes(&mut rendered[rl..], line);
                        let _ = ring.try_push(&AsutraGpuCommand::draw_text(
                            wx + draw_x + pad,
                            wy + VIEWPORT_Y + vy + 2,
                            node.fg_argb,
                            scale as u32,
                            &rendered[..rl],
                        ));
                    }
                }
                cur_y += line_h;
                first_line = false;
                off += take;
                while off < text.len() && (text[off] == b' ' || text[off] == b'\n') {
                    off += 1;
                }
            }

            if emit_hitboxes
                && (node.tag == TagKind::A || (node.flags & NODE_FLAG_UNDERLINE) != 0)
                && self.hitbox_count < MAX_HITBOXES
            {
                let vy = start_y - scroll_y;
                let bh = cur_y - start_y;
                if vy + bh >= 0 && vy < VIEWPORT_H {
                    self.hitboxes[self.hitbox_count] = HitBox {
                        kind: HitKind::Link,
                        node_idx: i as u16,
                        x: draw_x,
                        y: VIEWPORT_Y + vy,
                        w: avail_w.min((text.len() as i32) * char_w + pad * 2 + 8),
                        h: bh.max(line_h),
                    };
                    self.hitbox_count += 1;
                }
            }

            cur_y += node.margin_px as i32;
            i += 1;
        }
        self.tabs[at].content_height = (cur_y + 24).max(VIEWPORT_H);
    }
}

/// Builds a GDI v1.0 `SubmitCommands` chrome batch (`FillRect`, `DrawBorderRect`, `FlushDirty`)
/// for `asutra-gui.aui` backends speaking `sys_gdi_dispatch`.
pub fn build_gdi_chrome_frame(
    target: BufferHandle,
    out_cmds: &mut [GdiBufferCommand; 5],
) -> GdiRequest {
    let mut c0 = GdiBufferCommand::EMPTY;
    c0.op = GdiBatchOp::FillRect as u32;
    c0.target = target;
    c0.rect = GdiRect { x: 0, y: 0, width: CHROME_WIN_W as u32, height: TAB_BAR_H as u32 };
    c0.primary_color = COL_TAB_STRIP;

    let mut c1 = GdiBufferCommand::EMPTY;
    c1.op = GdiBatchOp::FillRect as u32;
    c1.target = target;
    c1.rect = GdiRect { x: 0, y: NAV_BAR_Y, width: CHROME_WIN_W as u32, height: NAV_BAR_H as u32 };
    c1.primary_color = COL_NAV_BG;

    let mut c2 = GdiBufferCommand::EMPTY;
    c2.op = GdiBatchOp::DrawBorderRect as u32;
    c2.target = target;
    c2.rect = GdiRect { x: 140, y: NAV_BAR_Y + 6, width: 816, height: 28 };
    c2.primary_color = COL_OMNI_BG;
    c2.secondary_color = COL_BORDER;

    let mut c3 = GdiBufferCommand::EMPTY;
    c3.op = GdiBatchOp::FillRect as u32;
    c3.target = target;
    c3.rect = GdiRect { x: 0, y: BOOKMARK_BAR_Y, width: CHROME_WIN_W as u32, height: BOOKMARK_BAR_H as u32 };
    c3.primary_color = COL_BM_BG;

    let mut c4 = GdiBufferCommand::EMPTY;
    c4.op = GdiBatchOp::FlushDirty as u32;
    c4.target = target;
    c4.rect = GdiRect { x: 0, y: 0, width: CHROME_WIN_W as u32, height: CHROME_WIN_H as u32 };

    *out_cmds = [c0, c1, c2, c3, c4];
    let mut req = GdiRequest::new(GdiOp::SubmitCommands);
    req.submit_cmds.target = target;
    req.submit_cmds.command_count = 5;
    req.submit_cmds.batch_byte_len = (5 * core::mem::size_of::<GdiBufferCommand>()) as u32;
    req
}

fn draw_nav_btn(ring: &AsutraCommandRing, x: i32, y: i32, w: i32, h: i32, label: &[u8], fg: u32) {
    let _ = ring.try_push(&AsutraGpuCommand::draw_spatial_panel(
        x,
        y,
        w as u32,
        h as u32,
        0xFFF1_F5F9,
        COL_BORDER,
        0,
        5,
        255,
    ));
    let _ = ring.try_push(&AsutraGpuCommand::draw_text(
        x + (w / 2) - 3,
        y + 7,
        fg,
        1,
        label,
    ));
}

fn wrap_line_len(s: &[u8], max_cols: usize) -> usize {
    if max_cols == 0 || s.is_empty() {
        return 0;
    }
    if let Some(nl) = s[..s.len().min(max_cols)].iter().position(|&b| b == b'\n') {
        return nl;
    }
    if s.len() <= max_cols {
        return s.len();
    }
    if let Some(sp) = s[..max_cols].iter().rposition(|&b| b == b' ') {
        if sp > 0 {
            return sp;
        }
    }
    max_cols
}

fn put_bytes(dst: &mut [u8], src: &[u8]) -> usize {
    let n = dst.len().min(src.len());
    dst[..n].copy_from_slice(&src[..n]);
    n
}

fn put_u32(dst: &mut [u8], mut v: u32) -> usize {
    if v == 0 {
        if !dst.is_empty() {
            dst[0] = b'0';
            return 1;
        }
        return 0;
    }
    let mut rev = [0u8; 10];
    let mut n = 0usize;
    while v > 0 && n < 10 {
        rev[n] = b'0' + (v % 10) as u8;
        v /= 10;
        n += 1;
    }
    let take = n.min(dst.len());
    let mut i = 0usize;
    while i < take {
        dst[i] = rev[n - 1 - i];
        i += 1;
    }
    take
}

fn put_url_encoded(dst: &mut [u8], src: &[u8]) -> usize {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut o = 0usize;
    for &b in src {
        if o >= dst.len() {
            break;
        }
        if b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.' || b == b'~' {
            dst[o] = b;
            o += 1;
        } else if b == b' ' {
            dst[o] = b'+';
            o += 1;
        } else if o + 3 <= dst.len() {
            dst[o] = b'%';
            dst[o + 1] = HEX[(b >> 4) as usize];
            dst[o + 2] = HEX[(b & 0x0F) as usize];
            o += 3;
        } else {
            break;
        }
    }
    o
}
