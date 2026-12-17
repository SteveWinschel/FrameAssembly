//! QUIC UDP-Based Multiplexed and Secure Transport (RFC 9000 (QUIC Transport) / RFC 9001 (QUIC-TLS) / RFC 9114 (HTTP/3)) Layer 7 AST definitions.
//!
//! This module defines the abstract syntax tree (AST) configuration parameters for synthesizing
//! QUIC UDP-Based Multiplexed and Secure Transport packets over UDP port 443. On the wire, the protocol uses a RFC 9000 Long Header (`Header Form = 1`, `Fixed Bit = 1`, 2-bit Long Packet Type: `0x0` Initial, `0x1` 0-RTT, `0x2` Handshake, `0x3` Retry; 32-bit Version e.g. `0x00000001` v1 or `0x6b3343cf` v2; DCID Length + 64-bit DCID; SCID Length + 64-bit SCID; variable-length Token; Length; Packet Number) or 1-RTT Short Header (`Header Form = 0`, `Fixed Bit = 1`, DCID, Packet Number).
//! Every field in [`QuicSpec`] is optional so authors can emit zero-configuration default
//! frames or override specific protocol header fields and attributes.
//!
//! Canonical `.frasm` syntax:
//! `a -> b quic [initial | zerortt | handshake | retry | short] [version <u32>] [dcid <u64|hex>] [scid <u64|hex>] [token <str>] [pktnum <u32>] [sni <str>] [alpn <str>]`

use alloc::vec::Vec;

/// RFC 9000 QUIC Transport Protocol specification.
///
/// Syntax mapping: `quic [initial | zerortt | handshake | retry | short] [version <u32>] [dcid <u64|hex>] [scid <u64|hex>] [token <str>] [pktnum <u32>] [sni <str>] [alpn <str>]`
#[doc(alias = "quic")]
#[doc(alias = "HTTP3")]
#[doc(alias = "RFC 9000")]
#[doc(alias = "RFC9000")]
#[doc(alias = "initial")]
#[doc(alias = "zerortt")]
#[doc(alias = "handshake")]
#[doc(alias = "retry")]
#[doc(alias = "short")]
#[doc(alias = "version")]
#[doc(alias = "dcid")]
#[doc(alias = "scid")]
#[doc(alias = "token")]
#[doc(alias = "pktnum")]
#[doc(alias = "sni")]
#[doc(alias = "alpn")]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct QuicSpec<'a> {
    /// Initial packet flag.
    pub is_initial: bool,
    /// 0-RTT packet flag.
    pub is_zero_rtt: bool,
    /// Handshake packet flag.
    pub is_handshake: bool,
    /// Retry packet flag.
    pub is_retry: bool,
    /// Short header packet flag.
    pub is_short: bool,
    /// Version number.
    pub version: Option<u32>,
    /// Destination Connection ID (`u64` shorthand).
    pub dcid: Option<u64>,
    /// Variable-length Destination Connection ID bytes (`0..=20` bytes from hex literal).
    pub dcid_bytes: Option<Vec<u8>>,
    /// Source Connection ID (`u64` shorthand).
    pub scid: Option<u64>,
    /// Variable-length Source Connection ID bytes (`0..=20` bytes from hex literal).
    pub scid_bytes: Option<Vec<u8>>,
    /// Token string.
    pub token: Option<&'a str>,
    /// Packet number.
    pub pkt_num: Option<u32>,
    /// TLS 1.3 ClientHello Server Name Indication hostname (`sni "<host>"`).
    pub sni: Option<&'a str>,
    /// TLS 1.3 ClientHello Application-Layer Protocol Negotiation string (`alpn "<proto>"`).
    pub alpn: Option<&'a str>,
}
