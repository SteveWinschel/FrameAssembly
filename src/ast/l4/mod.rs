//! Layer 4 Transport protocols, TCP flags, header options, and transport modifiers.
//!
//! This module defines the abstract syntax tree structures for Layer 4 transport encapsulation
//! across IPv4 (`EtherType = 0x0800`) and IPv6 (`EtherType = 0x86DD`):
//! - **SCTP** (RFC 9260 / RFC 4960 Stream Control Transmission Protocol, IP Protocol `132`)
//!   with Castagnoli CRC32c checksumming and multi-stream chunk multiplexing
//! - **TCP** (RFC 9293 / RFC 7323 Transmission Control Protocol, IP Protocol `6`) with full
//!   control flags (`syn`, `ack`, `fin`, `rst`, `psh`, `urg`, `ece`, `cwr`) and RFC 7323/5925/8684 options
//! - **UDP** (RFC 768 User Datagram Protocol, IP Protocol `17`) connectionless datagram framing
//! - **DCCP** (RFC 4340 Datagram Congestion Control Protocol, IP Protocol `33`) with 48-bit sequences
//! - **UDP-Lite** (RFC 3828 Lightweight User Datagram Protocol, IP Protocol `136`) with partial coverage

use alloc::vec::Vec;

pub mod dccp;
pub mod sctp;
pub mod tcp;
pub mod udp;
pub mod udplite;

#[doc(inline)]
pub use dccp::*;
#[doc(inline)]
pub use sctp::*;
#[doc(inline)]
pub use tcp::*;
#[doc(inline)]
pub use udp::*;
#[doc(inline)]
pub use udplite::*;

/// Transport layer protocol selector for multi-transport application protocols (e.g., DNS, SIP, Syslog, Diameter).
///
/// Syntax mapping: `[tcp | udp | sctp | dccp | udplite]`
#[doc(alias = "L4")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportProto {
    /// Transmission Control Protocol (RFC 9293, IP Protocol `6`).
    Tcp,
    /// User Datagram Protocol (RFC 768, IP Protocol `17`).
    Udp,
    /// Stream Control Transmission Protocol (RFC 9260, IP Protocol `132`).
    Sctp,
    /// Datagram Congestion Control Protocol (RFC 4340, IP Protocol `33`).
    Dccp,
    /// Lightweight User Datagram Protocol (RFC 3828, IP Protocol `136`).
    Udplite,
}

impl TransportProto {
    /// Returns `true` when this transport acts as a universal L7 carrier (`sctp`, `dccp`, or `udplite`).
    #[must_use]
    pub const fn is_universal_carrier(self) -> bool {
        matches!(self, Self::Sctp | Self::Dccp | Self::Udplite)
    }
}

/// Layer 4 transport header modifiers applied to any transport or application frame statement.
///
/// Syntax mapping: `[srcport <u16>] [dstport <u16>] [transport tcp|udp|sctp|dccp|udplite] [seq <u32>] [acknum <u32>] [win <u16>] [urgent <u16>] [syn] [ack] [fin] [rst] [psh] [urg] [ece] [cwr] [mss <u16>] [wscale <u8>] [sackperm] [sackblock <u32> <u32>] [tsval <u32>] [tsecr <u32>] [tcpmd5 <hex>] [tfo <hex>] [tcpao <hex>] [mptcp <hex>] [badchecksum] [nochecksum]`
#[doc(alias = "Transport")]
#[doc(alias = "tcp")]
#[doc(alias = "udp")]
#[doc(alias = "sctp")]
#[doc(alias = "dccp")]
#[doc(alias = "udplite")]
#[doc(alias = "badchecksum")]
#[doc(alias = "nochecksum")]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct L4Modifiers {
    /// Explicit 16-bit source port override (`srcport <u16>`).
    pub src_port: Option<u16>,
    /// Explicit 16-bit destination port override (`dstport <u16>`).
    pub dst_port: Option<u16>,
    /// Explicit transport protocol override (`tcp`, `udp`, `sctp`, `dccp`, or `udplite`).
    pub transport: Option<TransportProto>,
    /// Ordered list of active TCP control flags (`syn`, `ack`, `fin`, `rst`, `psh`, `urg`, `ece`, `cwr`).
    pub tcp_flags: Vec<TcpFlag>,
    /// Optional 16-bit TCP Urgent Pointer override (`urgent <u16>`).
    pub urgent: Option<u16>,
    /// Optional RFC 7323 / RFC 2018 TCP header options (`mss`, `wscale`, `sackperm`, `sackblock`, `tsval`, `tsecr`, `tcpmd5`, `tfo`).
    pub tcp_options: Option<TcpOptions>,
    /// Optional RFC 9260 SCTP association and chunk parameters (`vtag`, `chunk`, `stream`, `ssn`, `ppid`).
    pub sctp_params: Option<SctpParams>,
    /// Optional RFC 3828 UDP-Lite checksum coverage byte count (`coverage <0|8..65535>`).
    pub coverage: Option<u16>,
    /// Optional RFC 4340 DCCP Congestion Control Value (`ccval <0..15>`).
    pub ccval: Option<u8>,
    /// Optional RFC 4340 DCCP Checksum Coverage nibble (`cscov <0..15>`).
    pub cscov: Option<u8>,
    /// Optional RFC 4340 DCCP 48-bit sequence number override (`seq <0..0xffffffffffff>`).
    pub dccp_seq48: Option<u64>,
    /// Optional RFC 4340 DCCP 48-bit acknowledgment number override (`acknum <0..0xffffffffffff>`).
    pub dccp_ack48: Option<u64>,
    /// Intentionally corrupts the Layer 4 checksum (TCP/UDP/ICMP/SCTP) for negative testing (`badchecksum`).
    pub bad_checksum: bool,
    /// Zeroes the optional IPv4 UDP checksum (`0x0000`, `nochecksum`).
    pub no_checksum: bool,
}
