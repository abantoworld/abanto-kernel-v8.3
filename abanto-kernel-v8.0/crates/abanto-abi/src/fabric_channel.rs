//! Sovereign Ring-3 Fabric Channel Contract (`abanto-abi::fabric_channel`)
//!
//! 100% `#![no_std]`, zero-heap data plane descriptors for Ring-3 fabric services
//! (`fabric_net.adm`, browser bridge, diagnostics CLI). Uses sovereign channel
//! naming with zero foreign OS dependencies.

use crate::module_lifecycle::DriverContext;

/// Reserved dynamic module ID for the Ring-3 network fabric driver (`fabric_net.adm`).
pub const ADM_ID_FABRIC_NET: u16 = 212;
pub const ADM_ID_NETSTACK: u16 = ADM_ID_FABRIC_NET;

/// Canonical Ring-3 virtual windows inside the isolated `fabric_net.adm` sandbox.
pub const ADM_FABRIC_REQ_VA: u64 = 0x0000_0066_0000_0000;
pub const ADM_FABRIC_DATA_VA: u64 = 0x0000_0068_0000_0000;
pub const ADM_FABRIC_RING_VA: u64 = 0x0000_006A_0000_0000;
pub const ADM_FABRIC_GRANT_VA: u64 = 0x0000_006C_0000_0000;
pub const ADM_FABRIC_DOORBELL_VA: u64 = 0x0000_006E_0000_0000;
pub const ADM_FABRIC_DATA_MAX: usize = 16 * 1024;

pub const FABRIC_MAX_CHANNELS: usize = 32;

pub const FABRIC_REQ_FLAG_ZERO_COPY_GRANT: u32 = 1 << 0;
pub const FABRIC_REQ_FLAG_DOORBELL_RING: u32 = 1 << 1;

/// Magic header for `CRB1` framed browser bridge packets.
pub const CHROMIUM_BRIDGE_MAGIC: u32 = 0x3142_5243;

#[repr(u16)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum ChromiumBridgeMsgKind {
    Hello = 1,
    Navigate = 2,
    FrameDelta = 3,
    InputEvent = 4,
    Ping = 5,
    Close = 6,
}

#[repr(C, packed)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct ChromiumBridgeHeader {
    pub magic: u32,
    pub msg_kind: u16,
    pub flags: u16,
    pub frame_seq: u32,
    pub payload_len: u32,
}

#[repr(u8)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum BbrPhase {
    Startup = 0,
    Drain = 1,
    ProbeBw = 2,
    ProbeRtt = 3,
}

#[repr(u8)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum FabricProto {
    Tcp = 0,
    Udp = 1,
    Tls13 = 2,
    Http1 = 3,
    Http3Quic = 4,
}

#[repr(u32)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum FabricNetOp {
    Open = 1,
    Connect = 2,
    TlsHandshake = 3,
    Send = 4,
    Recv = 5,
    Poll = 6,
    Close = 7,
    DnsResolve = 8,
    Ping = 9,
    HttpFetch = 10,
    Netstat = 11,
    DhcpRenew = 12,
    BridgeFrame = 13,
    BindDoorbell = 14,
}

#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct FabricIpAddr {
    pub is_v6: u8,
    pub _pad: [u8; 3],
    pub octets: [u8; 16],
}

impl FabricIpAddr {
    pub const ZERO_V4: Self = Self {
        is_v6: 0,
        _pad: [0; 3],
        octets: [0; 16],
    };

    #[inline(always)]
    pub const fn v4(a: u8, b: u8, c: u8, d: u8) -> Self {
        Self {
            is_v6: 0,
            _pad: [0; 3],
            octets: [a, b, c, d, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        }
    }

    #[inline(always)]
    pub const fn as_v4(&self) -> [u8; 4] {
        [self.octets[0], self.octets[1], self.octets[2], self.octets[3]]
    }
}

/// Zero-heap sovereign fabric request/response envelope exchanged between Ring-3
/// clients and the isolated `fabric_net.adm` driver.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct FabricNetRequest {
    pub op: u32,
    pub flags: u32,
    pub conduit_slot: u32,
    pub status_code: i32,
    pub port: u16,
    pub proto: u8,
    pub bbr_phase: u8,
    pub tls_version: u16,
    pub alpn_proto: u8,
    pub dhcp_bound: u8,
    pub link_up: u8,
    pub _pad0: [u8; 3],
    pub cipher_suite: u16,
    pub http_status: u16,
    pub peer_ip: FabricIpAddr,
    pub local_ipv4: [u8; 4],
    pub gateway_ipv4: [u8; 4],
    pub dns_ipv4: [u8; 4],
    pub local_ipv6: [u8; 16],
    pub data_ptr: u64,
    pub data_len: u32,
    pub data_cap: u32,
    pub bytes_transferred: u32,
    pub rtt_us: u32,
    pub cwnd_bytes: u32,
    pub active_sockets: u32,
    pub arp_entries: u32,
    pub ndp_entries: u32,
    pub dns_cache_entries: u32,
    pub tx_packets: u64,
    pub rx_packets: u64,
    pub host_len: u8,
    pub path_len: u8,
    pub summary_len: u8,
    pub _pad1: u8,
    pub host: [u8; 96],
    pub path: [u8; 128],
    pub summary: [u8; 96],
}

impl FabricNetRequest {
    pub const EMPTY: Self = Self {
        op: 0,
        flags: 0,
        conduit_slot: 0,
        status_code: 0,
        port: 0,
        proto: 0,
        bbr_phase: 0,
        tls_version: 0,
        alpn_proto: 0,
        dhcp_bound: 0,
        link_up: 0,
        _pad0: [0; 3],
        cipher_suite: 0,
        http_status: 0,
        peer_ip: FabricIpAddr::ZERO_V4,
        local_ipv4: [0; 4],
        gateway_ipv4: [0; 4],
        dns_ipv4: [0; 4],
        local_ipv6: [0; 16],
        data_ptr: 0,
        data_len: 0,
        data_cap: 0,
        bytes_transferred: 0,
        rtt_us: 0,
        cwnd_bytes: 0,
        active_sockets: 0,
        arp_entries: 0,
        ndp_entries: 0,
        dns_cache_entries: 0,
        tx_packets: 0,
        rx_packets: 0,
        host_len: 0,
        path_len: 0,
        summary_len: 0,
        _pad1: 0,
        host: [0; 96],
        path: [0; 128],
        summary: [0; 96],
    };

    #[inline(always)]
    pub const fn new(op: FabricNetOp) -> Self {
        let mut r = Self::EMPTY;
        r.op = op as u32;
        r
    }

    pub fn set_host(&mut self, bytes: &[u8]) {
        let n = bytes.len().min(self.host.len());
        self.host[..n].copy_from_slice(&bytes[..n]);
        self.host_len = n as u8;
    }

    pub fn host_bytes(&self) -> &[u8] {
        &self.host[..(self.host_len as usize).min(self.host.len())]
    }

    pub fn set_path(&mut self, bytes: &[u8]) {
        let n = bytes.len().min(self.path.len());
        self.path[..n].copy_from_slice(&bytes[..n]);
        self.path_len = n as u8;
    }

    pub fn path_bytes(&self) -> &[u8] {
        &self.path[..(self.path_len as usize).min(self.path.len())]
    }

    pub fn set_summary(&mut self, bytes: &[u8]) {
        let n = bytes.len().min(self.summary.len());
        self.summary[..n].copy_from_slice(&bytes[..n]);
        self.summary_len = n as u8;
    }

    pub fn summary_bytes(&self) -> &[u8] {
        &self.summary[..(self.summary_len as usize).min(self.summary.len())]
    }
}

pub type FabricChannelDispatchFn =
    extern "C" fn(ctx: *mut DriverContext, req: *mut FabricNetRequest) -> i64;
pub type RegisterFabricChannelFn = extern "C" fn(dispatch_fn: FabricChannelDispatchFn) -> i32;
