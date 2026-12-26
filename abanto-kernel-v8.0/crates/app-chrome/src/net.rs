//! Pure `#![no_std]` Zero-Heap HTTPS/HTTP Network Client (`chrome.aep` -> `netstack.adm`)
//!
//! Connects to `netstack.adm` (`ADM_ID_NETSTACK = 212`) via Ring-3 socket syscalls:
//! - DNS resolution (`FabricNetOp::DnsResolve` / `Connect`)
//! - TCP + TLS 1.3 hybrid handshake (`tls_version = 13`, ALPN `h2` / `http/1.1`)
//! - HTTP/1.1 `GET` + HTTP/2 connection preface & frame header encoding
//! - HTTP 301/302/303/307/308 redirect following (bounded, relative + absolute URLs)
//! - In-place `Transfer-Encoding: chunked` decoder inside static `[u8; 262144]` buffer

use abanto_abi::doorbell::{
    DoorbellDesc, DoorbellRingHeader, DoorbellRingPage, DB_FLAG_IRQ_WAKE, DB_OP_NET_BATCH,
    DB_OP_NET_POLL, DB_OP_NET_TX,
};
use abanto_abi::grant::{
    GrantCreateRequest, GRANT_FLAG_NONE, GRANT_PEER_ANY_ADM, GRANT_PERM_RW,
};
use abanto_abi::fabric_channel::{
    FabricIpAddr, FabricProto, FabricNetOp, FabricNetRequest, ADM_ID_NETSTACK, ADM_FABRIC_DATA_MAX,
    FABRIC_REQ_FLAG_DOORBELL_RING, FABRIC_REQ_FLAG_ZERO_COPY_GRANT,
};
use abanto_abi::sovereign_call::{ab_doorbell_register, ab_doorbell_ring, ab_grant_create, ab_grant_revoke, ab_net_channel_dispatch};

pub const HTTP_RESP_BUF_SIZE: usize = 262_144;
pub const MAX_URL_BYTES: usize = 256;
pub const MAX_HOST_BYTES: usize = 96;
pub const MAX_PATH_BYTES: usize = 128;
pub const MAX_REDIRECTS: usize = 5;
pub const MAX_RECV_POLLS: usize = 256;

pub const HTTP2_CONNECTION_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// Fixed zero-heap HTTP response body buffer (256 KiB in `.bss`).
pub static mut HTTP_RESP_BUF: [u8; HTTP_RESP_BUF_SIZE] = [0u8; HTTP_RESP_BUF_SIZE];

#[repr(C, align(4096))]
struct PageAlignedNetIoBuf {
    bytes: [u8; ADM_FABRIC_DATA_MAX],
}

/// Fixed 16 KiB page-aligned zero-copy grant window matching `ADM_FABRIC_DATA_MAX`.
static mut NET_IO_BUF: PageAlignedNetIoBuf = PageAlignedNetIoBuf {
    bytes: [0u8; ADM_FABRIC_DATA_MAX],
};

/// Fixed 8 KiB page-aligned SPSC async doorbell ring shared with `netstack.adm`.
static mut NET_DOORBELL_RING: DoorbellRingPage = DoorbellRingPage::ZERO;
static mut NET_DOORBELL_IDS: (u64, u64) = (0, 0);

fn ensure_net_doorbell(net_sock_cap: u64) -> (u64, u64) {
    let cur = unsafe { *core::ptr::addr_of!(NET_DOORBELL_IDS) };
    if cur.0 != 0 && cur.1 != 0 {
        return cur;
    }
    let page = unsafe { &mut *core::ptr::addr_of_mut!(NET_DOORBELL_RING) };
    let hdr_ptr = page.as_header_ptr();
    unsafe {
        (*hdr_ptr).init_in_place(0, 0, GRANT_PEER_ANY_ADM as u32);
    }
    let mut db_grant_req = GrantCreateRequest::new(
        page.bytes.as_ptr() as u64,
        page.bytes.len() as u64,
        GRANT_PEER_ANY_ADM,
        GRANT_PERM_RW,
        GRANT_FLAG_NONE,
    );
    if ab_grant_create(&mut db_grant_req) <= 0 || db_grant_req.out_grant_id == 0 {
        return (0, 0);
    }
    let db_grant_id = db_grant_req.out_grant_id;
    let db_rc = ab_doorbell_register(db_grant_id, GRANT_PEER_ANY_ADM, DB_FLAG_IRQ_WAKE as u64);
    if db_rc <= 0 {
        let _ = ab_grant_revoke(db_grant_id);
        return (0, 0);
    }
    let db_id = db_rc as u64;
    unsafe {
        (*hdr_ptr).doorbell_id = db_id;
    }
    let mut bind_req = FabricNetRequest::new(FabricNetOp::BindDoorbell);
    bind_req.flags |= FABRIC_REQ_FLAG_DOORBELL_RING;
    bind_req.data_ptr = db_grant_id;
    bind_req.data_cap = core::mem::size_of::<DoorbellRingHeader>() as u32;
    bind_req.conduit_slot = (db_id & 0x7FFF_FFFF) as u32;
    if ab_net_channel_dispatch(net_sock_cap, &mut bind_req) < 0 {
        let _ = ab_grant_revoke(db_grant_id);
        return (0, 0);
    }
    unsafe {
        *core::ptr::addr_of_mut!(NET_DOORBELL_IDS) = (db_grant_id, db_id);
    }
    (db_grant_id, db_id)
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum UrlScheme {
    Http,
    Https,
    AbantoInternal,
}

#[derive(Copy, Clone)]
pub struct ParsedUrl {
    pub scheme: UrlScheme,
    pub tls: bool,
    pub port: u16,
    pub host: [u8; MAX_HOST_BYTES],
    pub host_len: u8,
    pub path: [u8; MAX_PATH_BYTES],
    pub path_len: u8,
}

impl ParsedUrl {
    pub const EMPTY: Self = Self {
        scheme: UrlScheme::Https,
        tls: true,
        port: 443,
        host: [0; MAX_HOST_BYTES],
        host_len: 0,
        path: [0; MAX_PATH_BYTES],
        path_len: 0,
    };

    #[inline]
    pub fn host_bytes(&self) -> &[u8] {
        &self.host[..(self.host_len as usize).min(MAX_HOST_BYTES)]
    }

    #[inline]
    pub fn path_bytes(&self) -> &[u8] {
        &self.path[..(self.path_len as usize).min(MAX_PATH_BYTES)]
    }

    /// Formats canonical URL back into `out`, returning written length.
    pub fn format_into(&self, out: &mut [u8]) -> usize {
        let prefix: &[u8] = match self.scheme {
            UrlScheme::Http => b"http://",
            UrlScheme::Https => b"https://",
            UrlScheme::AbantoInternal => b"abanto://",
        };
        let mut o = 0usize;
        o += copy_trunc(&mut out[o..], prefix);
        o += copy_trunc(&mut out[o..], self.host_bytes());
        let default_port = match self.scheme {
            UrlScheme::Http => 80,
            UrlScheme::Https => 443,
            UrlScheme::AbantoInternal => 0,
        };
        if self.port != 0 && self.port != default_port && self.scheme != UrlScheme::AbantoInternal {
            if o < out.len() {
                out[o] = b':';
                o += 1;
            }
            o += write_u32_decimal(&mut out[o..], self.port as u32);
        }
        let path = self.path_bytes();
        if path.is_empty() && self.scheme != UrlScheme::AbantoInternal {
            if o < out.len() {
                out[o] = b'/';
                o += 1;
            }
        } else {
            o += copy_trunc(&mut out[o..], path);
        }
        o
    }
}

/// Distinguishes URLs from search queries and normalizes into `ParsedUrl`.
/// Search queries rewrite to `https://html.duckduckgo.com/html/?q=<encoded>`.
pub fn parse_omnibox_or_url(raw_in: &[u8]) -> Option<ParsedUrl> {
    let raw = trim_ascii(raw_in);
    if raw.is_empty() {
        return None;
    }
    if starts_with_ci(raw, b"https://")
        || starts_with_ci(raw, b"http://")
        || starts_with_ci(raw, b"abanto://")
    {
        return parse_url(raw);
    }
    // Heuristic: contains spaces or no dot (and not localhost) -> search query.
    let has_space = raw.iter().any(|&b| b == b' ' || b == b'\t');
    let host_part_end = raw
        .iter()
        .position(|&b| b == b'/' || b == b'?' || b == b':')
        .unwrap_or(raw.len());
    let host_part = &raw[..host_part_end];
    let looks_like_host = !has_space
        && (host_part.contains(&b'.') || eq_ci(host_part, b"localhost"));

    if looks_like_host {
        let mut buf = [0u8; MAX_URL_BYTES];
        let mut o = 0usize;
        o += copy_trunc(&mut buf[o..], b"https://");
        o += copy_trunc(&mut buf[o..], raw);
        parse_url(&buf[..o])
    } else {
        let mut url = ParsedUrl::EMPTY;
        url.scheme = UrlScheme::Https;
        url.tls = true;
        url.port = 443;
        let host = b"html.duckduckgo.com";
        url.host[..host.len()].copy_from_slice(host);
        url.host_len = host.len() as u8;
        let mut p = 0usize;
        p += copy_trunc(&mut url.path[p..], b"/html/?q=");
        p += url_encode_query(&mut url.path[p..], raw);
        url.path_len = p as u8;
        Some(url)
    }
}

pub fn parse_url(raw_in: &[u8]) -> Option<ParsedUrl> {
    let raw = trim_ascii(raw_in);
    if raw.is_empty() {
        return None;
    }
    let mut url = ParsedUrl::EMPTY;
    let rest = if starts_with_ci(raw, b"https://") {
        url.scheme = UrlScheme::Https;
        url.tls = true;
        url.port = 443;
        &raw[8..]
    } else if starts_with_ci(raw, b"http://") {
        url.scheme = UrlScheme::Http;
        url.tls = false;
        url.port = 80;
        &raw[7..]
    } else if starts_with_ci(raw, b"abanto://") {
        url.scheme = UrlScheme::AbantoInternal;
        url.tls = false;
        url.port = 0;
        &raw[9..]
    } else {
        return None;
    };

    // Strip any URL fragment `#...` before sending over HTTP.
    let no_frag = match rest.iter().position(|&b| b == b'#') {
        Some(pos) => &rest[..pos],
        None => rest,
    };

    let auth_end = no_frag
        .iter()
        .position(|&b| b == b'/' || b == b'?')
        .unwrap_or(no_frag.len());
    let authority = &no_frag[..auth_end];
    let tail = &no_frag[auth_end..];

    if authority.is_empty() && url.scheme != UrlScheme::AbantoInternal {
        return None;
    }

    let (host_slice, port_slice) = if let Some(colon) = authority.iter().rposition(|&b| b == b':') {
        if authority[colon + 1..].iter().all(|b| b.is_ascii_digit()) && colon + 1 < authority.len() {
            (&authority[..colon], Some(&authority[colon + 1..]))
        } else {
            (authority, None)
        }
    } else {
        (authority, None)
    };

    if let Some(ps) = port_slice {
        if let Some(p) = parse_u32_decimal(ps) {
            if p > 0 && p <= 65535 {
                url.port = p as u16;
            }
        }
    }

    let hlen = host_slice.len().min(MAX_HOST_BYTES);
    url.host[..hlen].copy_from_slice(&host_slice[..hlen]);
    url.host_len = hlen as u8;

    if tail.is_empty() {
        url.path[0] = b'/';
        url.path_len = 1;
    } else if tail[0] == b'?' {
        url.path[0] = b'/';
        let n = copy_trunc(&mut url.path[1..], tail);
        url.path_len = (1 + n) as u8;
    } else {
        let n = copy_trunc(&mut url.path[..], tail);
        url.path_len = n as u8;
    }
    Some(url)
}

/// Resolves an HTTP `Location` header value against `base` (supports absolute,
/// protocol-relative `//host/...`, root-relative `/path`, and relative paths).
pub fn resolve_redirect_location(base: &ParsedUrl, loc_in: &[u8]) -> Option<ParsedUrl> {
    let loc = trim_ascii(loc_in);
    if loc.is_empty() {
        return None;
    }
    if starts_with_ci(loc, b"https://")
        || starts_with_ci(loc, b"http://")
        || starts_with_ci(loc, b"abanto://")
    {
        return parse_url(loc);
    }
    if loc.starts_with(b"//") {
        let mut tmp = [0u8; MAX_URL_BYTES];
        let mut o = 0usize;
        o += copy_trunc(
            &mut tmp[o..],
            if base.tls { b"https:" as &[u8] } else { b"http:" as &[u8] },
        );
        o += copy_trunc(&mut tmp[o..], loc);
        return parse_url(&tmp[..o]);
    }
    let mut next = *base;
    if loc.starts_with(b"/") {
        let n = copy_trunc(&mut next.path[..], loc);
        next.path_len = n as u8;
        return Some(next);
    }
    // Relative path: keep directory prefix of `base.path`.
    let bp = base.path_bytes();
    let dir_end = match bp.iter().rposition(|&b| b == b'/') {
        Some(pos) => pos + 1,
        None => 0,
    };
    let mut new_path = [0u8; MAX_PATH_BYTES];
    let mut o = 0usize;
    if dir_end == 0 {
        new_path[0] = b'/';
        o = 1;
    } else {
        o += copy_trunc(&mut new_path[o..], &bp[..dir_end]);
    }
    o += copy_trunc(&mut new_path[o..], loc);
    next.path = new_path;
    next.path_len = o as u8;
    Some(next)
}

#[derive(Copy, Clone)]
pub struct HttpResponseHead {
    pub status_code: u16,
    pub body_offset: usize,
    pub content_length: Option<usize>,
    pub chunked: bool,
    pub location: [u8; MAX_URL_BYTES],
    pub location_len: u16,
    pub content_type: [u8; 64],
    pub content_type_len: u8,
}

impl HttpResponseHead {
    pub const EMPTY: Self = Self {
        status_code: 0,
        body_offset: 0,
        content_length: None,
        chunked: false,
        location: [0; MAX_URL_BYTES],
        location_len: 0,
        content_type: [0; 64],
        content_type_len: 0,
    };

    #[inline]
    pub fn location_bytes(&self) -> &[u8] {
        &self.location[..(self.location_len as usize).min(MAX_URL_BYTES)]
    }

    #[inline]
    pub fn content_type_bytes(&self) -> &[u8] {
        &self.content_type[..(self.content_type_len as usize).min(64)]
    }
}

/// Builds an HTTP/1.1 `GET` request into `out`, returning written byte length.
pub fn build_http1_get_request(out: &mut [u8], url: &ParsedUrl) -> usize {
    let mut o = 0usize;
    o += copy_trunc(&mut out[o..], b"GET ");
    let path = url.path_bytes();
    o += copy_trunc(&mut out[o..], if path.is_empty() { b"/" as &[u8] } else { path });
    o += copy_trunc(&mut out[o..], b" HTTP/1.1\r\nHost: ");
    o += copy_trunc(&mut out[o..], url.host_bytes());
    let default_port = if url.tls { 443 } else { 80 };
    if url.port != 0 && url.port != default_port {
        o += copy_trunc(&mut out[o..], b":");
        o += write_u32_decimal(&mut out[o..], url.port as u32);
    }
    o += copy_trunc(
        &mut out[o..],
        b"\r\nUser-Agent: AbantoChrome/8.1 (no_std; ADM8/AEP8)\r\n\
Accept: text/html,text/plain;q=0.9,*/*;q=0.5\r\n\
Accept-Encoding: identity\r\n\
Connection: close\r\n\r\n",
    );
    o
}

/// Writes an HTTP/2 9-byte frame header + payload (RFC 9113).
pub fn write_http2_frame(
    out: &mut [u8],
    frame_type: u8,
    flags: u8,
    stream_id: u32,
    payload: &[u8],
) -> usize {
    let total = 9 + payload.len();
    if out.len() < total {
        return 0;
    }
    let len = payload.len() as u32;
    out[0] = ((len >> 16) & 0xFF) as u8;
    out[1] = ((len >> 8) & 0xFF) as u8;
    out[2] = (len & 0xFF) as u8;
    out[3] = frame_type;
    out[4] = flags;
    let sid = stream_id & 0x7FFF_FFFF;
    out[5..9].copy_from_slice(&sid.to_be_bytes());
    if !payload.is_empty() {
        out[9..total].copy_from_slice(payload);
    }
    total
}

/// Builds an HTTP/2 connection preface + empty SETTINGS frame for ALPN `h2` negotiation.
pub fn build_http2_startup_frames(out: &mut [u8]) -> usize {
    let mut o = copy_trunc(out, HTTP2_CONNECTION_PREFACE);
    o += write_http2_frame(&mut out[o..], 0x04, 0x00, 0, &[]);
    o
}

/// Parses an HTTP/1.x or HTTP/2-text response head (`\r\n\r\n` delimited).
pub fn parse_http_response_head(raw: &[u8]) -> Option<HttpResponseHead> {
    let hdr_end = find_bytes(raw, b"\r\n\r\n")?;
    let body_offset = hdr_end + 4;
    let head_bytes = &raw[..hdr_end];
    let mut head = HttpResponseHead::EMPTY;
    head.body_offset = body_offset;

    let mut pos = 0usize;
    let mut first_line = true;
    while pos <= head_bytes.len() {
        let line_end = find_bytes(&head_bytes[pos..], b"\r\n")
            .map(|r| pos + r)
            .unwrap_or(head_bytes.len());
        let line = &head_bytes[pos..line_end];
        pos = line_end + 2;
        if line.is_empty() {
            continue;
        }
        if first_line {
            first_line = false;
            // Parse status code from `HTTP/1.1 200 OK`
            if let Some(sp) = line.iter().position(|&b| b == b' ') {
                let after = trim_ascii(&line[sp + 1..]);
                let code_end = after
                    .iter()
                    .position(|&b| !b.is_ascii_digit())
                    .unwrap_or(after.len());
                if let Some(code) = parse_u32_decimal(&after[..code_end]) {
                    head.status_code = code.min(999) as u16;
                }
            }
            continue;
        }
        if let Some(colon) = line.iter().position(|&b| b == b':') {
            let k = trim_ascii(&line[..colon]);
            let v = trim_ascii(&line[colon + 1..]);
            if eq_ci(k, b"content-length") {
                if let Some(cl) = parse_u32_decimal(v) {
                    head.content_length = Some(cl as usize);
                }
            } else if eq_ci(k, b"transfer-encoding") {
                if contains_ci(v, b"chunked") {
                    head.chunked = true;
                }
            } else if eq_ci(k, b"location") {
                let n = copy_trunc(&mut head.location[..], v);
                head.location_len = n as u16;
            } else if eq_ci(k, b"content-type") {
                let n = copy_trunc(&mut head.content_type[..], v);
                head.content_type_len = n as u8;
            }
        }
    }
    Some(head)
}

/// Decodes HTTP/1.1 `Transfer-Encoding: chunked` **in-place** inside `buf[..len]`.
/// Returns `Some(decoded_len)` when valid (or partial if truncated before terminator).
pub fn decode_chunked_in_place(buf: &mut [u8], len: usize) -> Option<usize> {
    let mut r = 0usize;
    let mut w = 0usize;
    while r < len {
        let crlf_rel = find_bytes(&buf[r..len], b"\r\n")?;
        let size_line = &buf[r..r + crlf_rel];
        // Ignore optional chunk extensions after `;`.
        let hex_end = size_line
            .iter()
            .position(|&b| b == b';')
            .unwrap_or(size_line.len());
        let chunk_size = parse_hex_usize(trim_ascii(&size_line[..hex_end]))?;
        r += crlf_rel + 2;
        if chunk_size == 0 {
            return Some(w);
        }
        if r + chunk_size > len {
            // Partial body available; copy remaining intact bytes.
            let avail = len - r;
            buf.copy_within(r..r + avail, w);
            w += avail;
            return Some(w);
        }
        buf.copy_within(r..r + chunk_size, w);
        w += chunk_size;
        r += chunk_size;
        if r + 2 <= len && buf[r] == b'\r' && buf[r + 1] == b'\n' {
            r += 2;
        }
    }
    Some(w)
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum FetchError {
    InvalidUrl,
    NoNetCapability,
    DnsFailed,
    ConnectFailed,
    TlsFailed,
    SendFailed,
    EmptyResponse,
    TooManyRedirects,
}

impl FetchError {
    pub fn label(self) -> &'static [u8] {
        match self {
            Self::InvalidUrl => b"Invalid URL",
            Self::NoNetCapability => b"Offline: no netstack.adm capability granted",
            Self::DnsFailed => b"DNS lookup failed via netstack.adm",
            Self::ConnectFailed => b"TCP connect failed",
            Self::TlsFailed => b"TLS 1.3 handshake failed",
            Self::SendFailed => b"HTTP request send failed",
            Self::EmptyResponse => b"No response from server",
            Self::TooManyRedirects => b"Too many HTTP redirects (>5)",
        }
    }
}

#[derive(Copy, Clone)]
pub struct FetchMeta {
    pub http_status: u16,
    pub body_len: usize,
    pub total_rx: usize,
    pub redirects: u8,
    pub alpn_proto: u16,
    pub tls_used: bool,
    pub chunked: bool,
    pub peer_ip: [u8; 4],
    pub rtt_us: u32,
    pub final_url: ParsedUrl,
    pub netstack_id: u16,
}

impl FetchMeta {
    pub const EMPTY: Self = Self {
        http_status: 0,
        body_len: 0,
        total_rx: 0,
        redirects: 0,
        alpn_proto: 1,
        tls_used: false,
        chunked: false,
        peer_ip: [0; 4],
        rtt_us: 0,
        final_url: ParsedUrl::EMPTY,
        netstack_id: ADM_ID_NETSTACK,
    };
}

/// Fetches a live HTTP/HTTPS URL over `netstack.adm` (`id=212`) into `HTTP_RESP_BUF`.
/// Returns `Ok((meta, body_slice))` with `body_slice` pointing to the decoded body bytes.
pub fn fetch_live_url(
    net_sock_cap: u64,
    initial: &ParsedUrl,
) -> Result<(FetchMeta, &'static [u8]), FetchError> {
    if net_sock_cap == 0 {
        return Err(FetchError::NoNetCapability);
    }

    let mut current = *initial;
    let mut redirects = 0u8;

    loop {
        if current.host_len == 0 {
            return Err(FetchError::InvalidUrl);
        }

        // 1. DNS lookup via netstack.adm (DoT/853 + UDP/53).
        let mut dns_req = FabricNetRequest::new(FabricNetOp::DnsResolve);
        dns_req.set_host(current.host_bytes());
        dns_req.tls_version = if current.tls { 13 } else { 0 };
        let peer_ip = if ab_net_channel_dispatch(net_sock_cap, &mut dns_req) >= 0
            && dns_req.peer_ip.as_v4() != [0; 4]
        {
            dns_req.peer_ip
        } else {
            // Allow netstack.adm Connect handler to also retry DNS resolution.
            FabricIpAddr::ZERO_V4
        };

        // 2. Open socket (`Tls13` for HTTPS, `Http1` for plaintext HTTP).
        let mut open_req = FabricNetRequest::new(FabricNetOp::Open);
        open_req.proto = if current.tls {
            FabricProto::Tls13 as u8
        } else {
            FabricProto::Http1 as u8
        };
        open_req.tls_version = if current.tls { 13 } else { 0 };
        let conduit_id = ab_net_channel_dispatch(net_sock_cap, &mut open_req);
        if conduit_id < 0 {
            return Err(FetchError::ConnectFailed);
        }
        let conduit_slot: u32 = if open_req.conduit_slot != 0 && open_req.conduit_slot != u32::MAX {
            open_req.conduit_slot
        } else {
            conduit_id as u32
        };

        // 3. TCP Connect (with optional TFO + BBR managed by netstack.adm).
        let mut conn_req = FabricNetRequest::new(FabricNetOp::Connect);
        conn_req.conduit_slot = conduit_slot;
        conn_req.set_host(current.host_bytes());
        conn_req.peer_ip = peer_ip;
        conn_req.port = current.port;
        conn_req.tls_version = if current.tls { 13 } else { 0 };
        let conn_rc = ab_net_channel_dispatch(net_sock_cap, &mut conn_req);
        if conn_rc < 0 {
            let mut close_req = FabricNetRequest::new(FabricNetOp::Close);
            close_req.conduit_slot = conduit_slot;
            let _ = ab_net_channel_dispatch(net_sock_cap, &mut close_req);
            return Err(if conn_req.status_code == -3 {
                FetchError::DnsFailed
            } else {
                FetchError::ConnectFailed
            });
        }
        let resolved_v4 = conn_req.peer_ip.as_v4();
        let mut rtt_us = conn_req.rtt_us;

        // 4. TLS 1.3 handshake with ALPN h2 preference (fallback to http/1.1).
        let mut alpn = 1u16;
        if current.tls {
            let mut tls_req = FabricNetRequest::new(FabricNetOp::TlsHandshake);
            tls_req.conduit_slot = conduit_slot;
            tls_req.set_host(current.host_bytes());
            tls_req.port = current.port;
            tls_req.tls_version = 13;
            tls_req.alpn_proto = 2; // Request h2, accept http/1.1
            if ab_net_channel_dispatch(net_sock_cap, &mut tls_req) < 0 {
                let mut close_req = FabricNetRequest::new(FabricNetOp::Close);
                close_req.conduit_slot = conduit_slot;
                let _ = ab_net_channel_dispatch(net_sock_cap, &mut close_req);
                return Err(FetchError::TlsFailed);
            }
            alpn = if tls_req.alpn_proto == 2 { 2 } else { 1 };
            rtt_us = tls_req.rtt_us.max(rtt_us);
        }

        // 5. Build and transmit HTTP/1.1 GET using Zero-Copy Grant + Lock-Free Async Doorbell Ring.
        let (_db_grant_id, db_id) = ensure_net_doorbell(net_sock_cap);
        let io_buf = unsafe { &mut (*core::ptr::addr_of_mut!(NET_IO_BUF)).bytes };
        let req_len = if alpn == 2 && current.tls && (current.path_bytes() == b"/.well-known/h2-probe") {
            build_http2_startup_frames(io_buf)
        } else {
            build_http1_get_request(io_buf, &current)
        };
        let mut grant_req = GrantCreateRequest::new(
            io_buf.as_ptr() as u64,
            ADM_FABRIC_DATA_MAX as u64,
            GRANT_PEER_ANY_ADM,
            GRANT_PERM_RW,
            GRANT_FLAG_NONE,
        );
        let grant_id: u64 = if ab_grant_create(&mut grant_req) > 0 && grant_req.out_grant_id != 0 {
            grant_req.out_grant_id
        } else {
            0
        };

        let mut transmitted_via_doorbell = false;
        if db_id != 0 && grant_id != 0 {
            let db_hdr = unsafe {
                &*((*core::ptr::addr_of_mut!(NET_DOORBELL_RING)).as_header_ptr()
                    as *const DoorbellRingHeader)
            };
            let tx_desc = DoorbellDesc::net_batch(
                DB_OP_NET_TX,
                (conduit_slot & 0x7FFF_FFFF) as i32,
                grant_id,
                0,
                req_len as u32,
                conduit_slot as u64,
            );
            let poll_desc = DoorbellDesc::net_batch(
                DB_OP_NET_POLL,
                (conduit_slot & 0x7FFF_FFFF) as i32,
                0,
                0,
                0,
                1,
            );
            if db_hdr.try_push(&tx_desc).is_ok() {
                let mut batch = 1u64;
                if db_hdr.try_push(&poll_desc).is_ok() {
                    batch += 1;
                }
                let _ = ab_doorbell_ring(db_id, batch);
                let mut kick_poll = FabricNetRequest::new(FabricNetOp::Poll);
                kick_poll.conduit_slot = conduit_slot;
                kick_poll.flags |= FABRIC_REQ_FLAG_DOORBELL_RING;
                let _ = ab_net_channel_dispatch(net_sock_cap, &mut kick_poll);
                if db_hdr.is_empty() {
                    transmitted_via_doorbell = true;
                }
            }
        }

        if !transmitted_via_doorbell {
            let mut send_req = FabricNetRequest::new(FabricNetOp::Send);
            send_req.conduit_slot = conduit_slot;
            send_req.port = current.port;
            send_req.tls_version = if current.tls { 13 } else { 0 };
            send_req.alpn_proto = (alpn & 0xFF) as u8;
            if grant_id != 0 {
                send_req.flags |= FABRIC_REQ_FLAG_ZERO_COPY_GRANT;
                send_req.data_ptr = grant_id;
            } else {
                send_req.data_ptr = io_buf.as_ptr() as u64;
            }
            send_req.data_len = req_len as u32;
            if ab_net_channel_dispatch(net_sock_cap, &mut send_req) < 0 {
                if grant_id != 0 {
                    let _ = ab_grant_revoke(grant_id);
                }
                let mut close_req = FabricNetRequest::new(FabricNetOp::Close);
                close_req.conduit_slot = conduit_slot;
                let _ = ab_net_channel_dispatch(net_sock_cap, &mut close_req);
                return Err(FetchError::SendFailed);
            }
        }

        // 6. Receive loop into static 256 KiB `HTTP_RESP_BUF` (doorbell-batched poll + zero-copy recv).
        let resp = unsafe { &mut *core::ptr::addr_of_mut!(HTTP_RESP_BUF) };
        let mut total_rx = 0usize;
        let mut idle_polls = 0usize;
        let mut parsed_head: Option<HttpResponseHead> = None;

        while total_rx < HTTP_RESP_BUF_SIZE && idle_polls < MAX_RECV_POLLS {
            if db_id != 0 {
                let db_hdr = unsafe {
                    &*((*core::ptr::addr_of_mut!(NET_DOORBELL_RING)).as_header_ptr()
                        as *const DoorbellRingHeader)
                };
                let batch_desc = DoorbellDesc::net_batch(
                    DB_OP_NET_BATCH,
                    (conduit_slot & 0x7FFF_FFFF) as i32,
                    0,
                    0,
                    0,
                    (idle_polls as u64).wrapping_add(1),
                );
                if db_hdr.try_push(&batch_desc).is_ok() {
                    let _ = ab_doorbell_ring(db_id, 1);
                }
            } else {
                let mut poll_req = FabricNetRequest::new(FabricNetOp::Poll);
                poll_req.conduit_slot = conduit_slot;
                let _ = ab_net_channel_dispatch(net_sock_cap, &mut poll_req);
            }

            let want = (HTTP_RESP_BUF_SIZE - total_rx).min(ADM_FABRIC_DATA_MAX);
            let mut recv_req = FabricNetRequest::new(FabricNetOp::Recv);
            recv_req.conduit_slot = conduit_slot;
            if db_id != 0 {
                recv_req.flags |= FABRIC_REQ_FLAG_DOORBELL_RING;
            }
            if grant_id != 0 {
                recv_req.flags |= FABRIC_REQ_FLAG_ZERO_COPY_GRANT;
                recv_req.data_ptr = grant_id;
            } else {
                recv_req.data_ptr = io_buf.as_mut_ptr() as u64;
            }
            recv_req.data_cap = want as u32;
            let got_rc = ab_net_channel_dispatch(net_sock_cap, &mut recv_req);
            let got = (recv_req.bytes_transferred as usize).min(want);
            if got_rc < 0 {
                break;
            }
            if got == 0 {
                idle_polls += 1;
                if let Some(ref h) = parsed_head {
                    if let Some(cl) = h.content_length {
                        if total_rx >= h.body_offset + cl {
                            break;
                        }
                    }
                    if h.chunked && total_rx >= h.body_offset + 5 {
                        if find_bytes(&resp[h.body_offset..total_rx], b"0\r\n\r\n").is_some() {
                            break;
                        }
                    }
                }
                continue;
            }
            idle_polls = 0;
            resp[total_rx..total_rx + got].copy_from_slice(&io_buf[..got]);
            total_rx += got;

            if parsed_head.is_none() {
                parsed_head = parse_http_response_head(&resp[..total_rx]);
            }
            if let Some(ref h) = parsed_head {
                if let Some(cl) = h.content_length {
                    if total_rx >= h.body_offset + cl {
                        break;
                    }
                }
                if h.chunked && find_bytes(&resp[h.body_offset..total_rx], b"0\r\n\r\n").is_some() {
                    break;
                }
            }
        }

        // 7. Revoke zero-copy grant and close socket cleanly.
        if grant_id != 0 {
            let _ = ab_grant_revoke(grant_id);
        }
        let mut close_req = FabricNetRequest::new(FabricNetOp::Close);
        close_req.conduit_slot = conduit_slot;
        let _ = ab_net_channel_dispatch(net_sock_cap, &mut close_req);

        if total_rx == 0 {
            return Err(FetchError::EmptyResponse);
        }

        // 8. Parse HTTP headers, follow 301/302/303/307/308 redirects, decode chunked in-place.
        let Some(head) = parsed_head.or_else(|| parse_http_response_head(&resp[..total_rx])) else {
            // Raw HTML/text body without HTTP header framing.
            let meta = FetchMeta {
                http_status: 200,
                body_len: total_rx,
                total_rx,
                redirects,
                alpn_proto: alpn,
                tls_used: current.tls,
                chunked: false,
                peer_ip: resolved_v4,
                rtt_us,
                final_url: current,
                netstack_id: ADM_ID_NETSTACK,
            };
            return Ok((meta, &resp[..total_rx]));
        };

        if matches!(head.status_code, 301 | 302 | 303 | 307 | 308) && head.location_len > 0 {
            if redirects as usize >= MAX_REDIRECTS {
                return Err(FetchError::TooManyRedirects);
            }
            let next_url = resolve_redirect_location(&current, head.location_bytes())
                .ok_or(FetchError::InvalidUrl)?;
            current = next_url;
            redirects = redirects.saturating_add(1);
            continue;
        }

        let raw_body_len = total_rx.saturating_sub(head.body_offset);
        if raw_body_len > 0 {
            resp.copy_within(head.body_offset..head.body_offset + raw_body_len, 0);
        }
        let body_len = if head.chunked {
            decode_chunked_in_place(resp, raw_body_len).unwrap_or(raw_body_len)
        } else if let Some(cl) = head.content_length {
            raw_body_len.min(cl)
        } else {
            raw_body_len
        };

        let meta = FetchMeta {
            http_status: if head.status_code > 0 { head.status_code } else { 200 },
            body_len,
            total_rx,
            redirects,
            alpn_proto: alpn,
            tls_used: current.tls,
            chunked: head.chunked,
            peer_ip: resolved_v4,
            rtt_us,
            final_url: current,
            netstack_id: ADM_ID_NETSTACK,
        };
        return Ok((meta, &resp[..body_len]));
    }
}

fn copy_trunc(dst: &mut [u8], src: &[u8]) -> usize {
    let n = dst.len().min(src.len());
    dst[..n].copy_from_slice(&src[..n]);
    n
}

fn write_u32_decimal(dst: &mut [u8], mut v: u32) -> usize {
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

fn parse_u32_decimal(s: &[u8]) -> Option<u32> {
    if s.is_empty() {
        return None;
    }
    let mut val = 0u32;
    let mut seen = false;
    for &b in s {
        if !b.is_ascii_digit() {
            break;
        }
        val = val.checked_mul(10)?.checked_add((b - b'0') as u32)?;
        seen = true;
    }
    if seen { Some(val) } else { None }
}

fn parse_hex_usize(s: &[u8]) -> Option<usize> {
    if s.is_empty() {
        return None;
    }
    let mut val = 0usize;
    let mut seen = false;
    for &b in s {
        let d = match b {
            b'0'..=b'9' => (b - b'0') as usize,
            b'a'..=b'f' => (b - b'a' + 10) as usize,
            b'A'..=b'F' => (b - b'A' + 10) as usize,
            _ => return None,
        };
        val = val.checked_mul(16)?.checked_add(d)?;
        seen = true;
    }
    if seen { Some(val) } else { None }
}

fn url_encode_query(dst: &mut [u8], src: &[u8]) -> usize {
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

fn trim_ascii(mut s: &[u8]) -> &[u8] {
    while let Some(&b) = s.first() {
        if b == b' ' || b == b'\t' || b == b'\r' || b == b'\n' {
            s = &s[1..];
        } else {
            break;
        }
    }
    while let Some(&b) = s.last() {
        if b == b' ' || b == b'\t' || b == b'\r' || b == b'\n' {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

fn starts_with_ci(hay: &[u8], prefix_lower: &[u8]) -> bool {
    if hay.len() < prefix_lower.len() {
        return false;
    }
    let mut i = 0usize;
    while i < prefix_lower.len() {
        if hay[i].to_ascii_lowercase() != prefix_lower[i] {
            return false;
        }
        i += 1;
    }
    true
}

fn eq_ci(a: &[u8], b_lower: &[u8]) -> bool {
    a.len() == b_lower.len() && starts_with_ci(a, b_lower)
}

fn contains_ci(hay: &[u8], needle_lower: &[u8]) -> bool {
    if needle_lower.is_empty() || hay.len() < needle_lower.len() {
        return false;
    }
    let mut i = 0usize;
    while i + needle_lower.len() <= hay.len() {
        if starts_with_ci(&hay[i..], needle_lower) {
            return true;
        }
        i += 1;
    }
    false
}

fn find_bytes(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    let mut i = 0usize;
    while i + needle.len() <= hay.len() {
        if &hay[i..i + needle.len()] == needle {
            return Some(i);
        }
        i += 1;
    }
    None
}
