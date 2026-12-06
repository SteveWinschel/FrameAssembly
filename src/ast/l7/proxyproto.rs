//! HAProxy PROXY Protocol (v1 ASCII and v2 Binary) Abstract Syntax Tree definitions.
//!
//! This module defines [`ProxyprotoSpec`], the AST representation of an HAProxy PROXY protocol
//! preamble sent over TCP port `10080` ahead of proxied client traffic. It supports both the
//! binary v2 header (`\r\n\r\n\x00\r\nQUIT\n` signature, command/family byte, IPv4/IPv6 endpoint
//! tuples, or `LOCAL` `UNSPEC`) and the human-readable v1 line format (`PROXY TCP4 ...`).

use core::net::IpAddr;

/// HAProxy PROXY Protocol (v1 and v2) specification.
///
/// Syntax mapping: `proxyproto [v1 | v2] [local] [clientip <ip>] [serverip <ip>] [clientport <u16>] [serverport <u16>]`
#[doc(alias = "proxyproto")]
#[doc(alias = "PROXY protocol")]
#[doc(alias = "HAProxy")]
#[doc(alias = "10080")]
#[doc(alias = "v1")]
#[doc(alias = "v2")]
#[doc(alias = "local")]
#[doc(alias = "clientip")]
#[doc(alias = "serverip")]
#[doc(alias = "clientport")]
#[doc(alias = "serverport")]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ProxyprotoSpec {
    /// Emit text-based PROXY v1 header (`PROXY TCP4/TCP6/UNKNOWN ...`).
    pub is_v1: bool,
    /// Emit binary PROXY v2 header (`\r\n\r\n\x00\r\nQUIT\n`, default).
    pub is_v2: bool,
    /// Emit `LOCAL` (`v2`) or `PROXY UNKNOWN` (`v1`) healthcheck command without endpoint tuple.
    pub is_local: bool,
    /// Optional proxied source/client IPv4 or IPv6 address (`clientip <ip>`).
    pub client_ip: Option<IpAddr>,
    /// Optional proxied destination/server IPv4 or IPv6 address (`serverip <ip>`).
    pub server_ip: Option<IpAddr>,
    /// Optional proxied source/client TCP port (`clientport <u16>`).
    pub client_port: Option<u16>,
    /// Optional proxied destination/server TCP port (`serverport <u16>`).
    pub server_port: Option<u16>,
}
