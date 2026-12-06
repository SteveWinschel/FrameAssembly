//! Babel Routing Protocol (RFC 8966) AST node definitions.
//!
//! This module defines [`BabelSpec`], representing RFC 8966 Babel routing control packets carried
//! over UDP port `6696` with default TTL/Hop Limit `1` toward multicast addresses `ff02::1:6`
//! (IPv6) or `224.0.0.111` (IPv4) unless overridden. Each Babel packet begins with the 4-byte
//! `[42, 2, body_len]` header followed by typed routing TLVs (`hello`, `ihu`, `update`,
//! `routereq`, or `seqnoreq`).

use std::net::IpAddr;

/// Babel Routing Protocol (RFC 8966, UDP port `6696`) packet specification.
///
/// Syntax mapping: `babel [hello|ihu|update|routereq|seqnoreq] [seqno <u16>] [interval <u16>] [metric <u16>] [prefix <ip>] [plen <u8>]`
#[doc(alias = "babel")]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BabelSpec<'a> {
    /// Babel TLV type (`hello`, `ihu`, `update`, `routereq`, or `seqnoreq`; default `hello`).
    pub msg_type: Option<&'a str>,
    /// 16-bit sequence number used in `hello`, `update`, and `seqnoreq` TLVs (`seqno <u16>`, default `1`).
    pub seq_no: Option<u16>,
    /// 16-bit interval in centiseconds for `hello`, `ihu`, and `update` TLVs (`interval <u16>`, default `400`).
    pub interval: Option<u16>,
    /// 16-bit route metric or RX cost for `ihu` and `update` TLVs (`metric <u16>`, default `96`).
    pub metric: Option<u16>,
    /// Target network prefix advertised or requested in `ihu`, `update`, `routereq`, and `seqnoreq` (`prefix <ip>`).
    pub prefix: Option<IpAddr>,
    /// Prefix length in bits for `update`, `routereq`, and `seqnoreq` (`plen <u8>`, default `24` IPv4 / `64` IPv6).
    pub plen: Option<u8>,
}
