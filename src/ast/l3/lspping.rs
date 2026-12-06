//! MPLS LSP Ping (RFC 8029) Layer 3 AST definitions.
//!
//! Defines the Abstract Syntax Tree (AST) specification for RFC 8029 Multiprotocol Label
//! Switching (MPLS) Label Switched Path (LSP) Echo Request and Echo Reply (`lspping`) packets
//! carried over UDP port `3503`. Encodes the 32-byte RFC 8029 Version `1` MPLS Echo header
//! (`request` or `reply`, `replymode`, `returncode`, Sender's `handle`, `seqnum`, timestamps)
//! followed by a Target FEC Stack TLV (`Type = 1`) carrying an LDP IPv4 or IPv6 Prefix sub-TLV.
//!
//! Canonical `.frasm` syntax:
//! `a -> b lspping [request | reply] [replymode <u8>] [returncode <u8>] [handle <u64>] [seqnum <u32>] [fec <ip>]`

use core::net::IpAddr;

/// RFC 8029 MPLS LSP Ping Echo Request / Reply (`lspping`, UDP port `3503`) specification.
///
/// Syntax mapping: `lspping [request | reply] [replymode <u8>] [returncode <u8>] [handle <u64>] [seqnum <u32>] [fec <ip>]`
#[doc(alias = "lspping")]
#[doc(alias = "MPLS-ECHO")]
#[doc(alias = "RFC 8029")]
#[doc(alias = "RFC8029")]
#[doc(alias = "3503")]
#[doc(alias = "request")]
#[doc(alias = "reply")]
#[doc(alias = "replymode")]
#[doc(alias = "returncode")]
#[doc(alias = "handle")]
#[doc(alias = "seqnum")]
#[doc(alias = "fec")]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LsppingSpec<'a> {
    /// MPLS Echo message type selector (`request` `1` or `reply` `2`, default `request`).
    pub msg_type: Option<&'a str>,
    /// 8-bit Reply Mode field (`replymode <u8>`, default `2` Reply via IPv4/IPv6 UDP packet).
    pub reply_mode: Option<u8>,
    /// 8-bit Return Code field (`returncode <u8>`, default `0`).
    pub return_code: Option<u8>,
    /// 32-bit Sender's Handle stored cleanly in `u64` (`handle <u64>`, default `1`).
    pub handle: Option<u64>,
    /// 32-bit MPLS Echo Sequence Number (`seqnum <u32>`, default `1`).
    pub seq_num: Option<u32>,
    /// Target FEC Stack LDP IPv4/IPv6 prefix address (`fec <ip>`, default `10.1.1.0`).
    pub fec: Option<IpAddr>,
}
