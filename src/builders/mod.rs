//! Multi-Layer Wire Packet Builders for the FrameAssembly Compiler.
//!
//! This module hierarchy implements deterministic wire-format packet synthesis across all 206
//! native protocols spanning OSI Layer 2 ([`l2`]: 34 Ethernet, switching, TSN, redundancy, SAN,
//! and industrial data-link protocols), Layer 3 ([`l3`]: 39 control, tunnel, VPN, first-hop
//! redundancy, and dynamic routing protocols), Layer 4 ([`l4`]: `tcp`, `udp`, `sctp`, `dccp`, and
//! `udplite`), and Layer 7 ([`l7`]: 128 infrastructure, web, cloud, mail, directory, storage,
//! database, messaging, industrial OT/ICS, telecom, smart-home, and `snmp1`/`snmp2`/`snmp3`
//! protocols).

use crate::ast::{L2Modifiers, L3Modifiers, L4Modifiers, TransportProto};
use core::net::IpAddr;

/// Wire synthesis context holding resolved endpoint addresses, transport ports, and layer modifiers.
#[derive(Debug, Clone)]
pub struct WireContext<'a> {
    /// Resolved source IPv4 or IPv6 address.
    pub src_ip: IpAddr,
    /// Resolved destination IPv4 or IPv6 address.
    pub dst_ip: IpAddr,
    /// Resolved 6-byte source IEEE 802.3 MAC address.
    pub src_mac: [u8; 6],
    /// Resolved 6-byte destination IEEE 802.3 MAC address.
    pub dst_mac: [u8; 6],
    /// Optional explicit transport protocol override (`tcp` or `udp`).
    pub transport: Option<TransportProto>,
    /// Resolved 16-bit source transport port (`srcport`).
    pub src_port: u16,
    /// Resolved 16-bit destination transport port (`dstport`).
    pub dst_port: u16,
    /// Optional explicit 32-bit TCP sequence number (`seq`).
    pub seq: Option<u32>,
    /// Optional explicit 32-bit TCP acknowledgment number (`acknum`).
    pub ack: Option<u32>,
    /// Borrowed Layer 2 VLAN, QinQ, and MPLS modifiers.
    pub l2: &'a L2Modifiers,
    /// Borrowed Layer 3 TTL, DSCP, ECN, IPv4 fragment, and IPv6 flow-label modifiers.
    pub l3: &'a L3Modifiers,
    /// Borrowed Layer 4 TCP/UDP port, flag, window, and option modifiers.
    pub l4: &'a L4Modifiers,
    /// Whether the packet sender (`src_ip`/`src_port`) holds the server role in its tracked flow.
    pub src_is_server: bool,
}

pub mod carriers;
pub mod l2;
pub mod l3;
pub mod l4;
pub mod l7;

/// Backwards-compatible alias for Layer 4 transport builders ([`l4`]).
#[doc(inline)]
pub use l4 as transport;
/// Re-export of SNMPv1/v2c/v3 builders ([`l7::snmp`]).
#[doc(inline)]
pub use l7::snmp;
