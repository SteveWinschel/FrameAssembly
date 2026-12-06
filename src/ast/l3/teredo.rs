//! Teredo IPv6-over-UDP Tunneling (RFC 4380) Layer 3 AST definitions.
//!
//! Defines the Abstract Syntax Tree (AST) specification for RFC 4380 Teredo IPv6-over-UDP
//! tunneling (`teredo`) packets carried over UDP port `3544`. Optionally prepends the RFC 4380
//! Authentication Header (`0x0001`, `auth`) and Origin Indication Header (`0x0000`, `origin`
//! with obfuscated IPv4 UDP `clientport` and `clientip`), ahead of the encapsulated 40-byte
//! Version `6` IPv6 header (`Next Header = 59` No Next Header targeting `inneripv6`).
//!
//! Canonical `.frasm` syntax:
//! `a -> b teredo [auth | origin] [clientport <u16>] [clientip <ip>] [inneripv6 <ip>]`

use core::net::IpAddr;

/// RFC 4380 Teredo IPv6-over-UDP Tunneling (`teredo`, UDP port `3544`) specification.
///
/// Syntax mapping: `teredo [auth | origin] [clientport <u16>] [clientip <ip>] [inneripv6 <ip>]`
#[doc(alias = "teredo")]
#[doc(alias = "RFC 4380")]
#[doc(alias = "RFC4380")]
#[doc(alias = "3544")]
#[doc(alias = "auth")]
#[doc(alias = "origin")]
#[doc(alias = "clientport")]
#[doc(alias = "clientip")]
#[doc(alias = "inneripv6")]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TeredoSpec {
    /// Emit RFC 4380 Teredo Authentication Header (`auth`, header indicator `0x0001`).
    pub has_auth: bool,
    /// Emit RFC 4380 Teredo Origin Indication Header (`origin`, header indicator `0x0000`).
    pub has_origin: bool,
    /// Obfuscated mapped client UDP port inside Origin Indication (`clientport <u16>`, default `12345`).
    pub client_port: Option<u16>,
    /// Obfuscated mapped client IPv4 address inside Origin Indication (`clientip <ip>`, default `192.0.2.1`).
    pub client_ip: Option<IpAddr>,
    /// Encapsulated inner IPv6 destination address (`inneripv6 <ip>`, default `2001:db8::1`).
    pub inner_ipv6: Option<IpAddr>,
}
