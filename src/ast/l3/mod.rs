//! Layer 3 Network, Routing, Tunneling, and Security protocols and modifiers for FrameAssembly AST.
//!
//! This module defines the abstract syntax tree structures for IPv4 (RFC 791) and IPv6 (RFC 8200)
//! packet header modifiers alongside all 39 Layer 3 control, routing, overlay tunneling,
//! redundancy, wireless/MPLS, and cryptographic security protocols:
//! - **AH** (RFC 4302 IPsec Authentication Header, IP protocol `51`)
//! - **Babel** (RFC 8966 Babel Routing Protocol over UDP port `6696`)
//! - **BFD / S-BFD** (RFC 5880 / RFC 7880 Bidirectional Forwarding Detection over UDP `3784` / `7784`)
//! - **BGP** (RFC 4271 Border Gateway Protocol v4 over TCP port `179`)
//! - **BMP** (RFC 7854 / RFC 8671 / RFC 9069 BGP Monitoring Protocol over TCP port `1790`)
//! - **CAPWAP** (RFC 5415 Control And Provisioning of Wireless Access Points over UDP `5246` / `5247`)
//! - **EIGRP** (RFC 7868 Enhanced Interior Gateway Routing Protocol, IP protocol `88`)
//! - **ERSPAN** (Encapsulated Remote Switch Port Analyzer Type II & III over GRE IP protocol `47`)
//! - **ESP / IPsec** (RFC 4303 IPsec Encapsulating Security Payload, IP protocol `50`)
//! - **GENEVE** (RFC 8926 Generic Network Virtualization Encapsulation over UDP port `6081`)
//! - **GLBP** (Cisco Gateway Load Balancing Protocol over UDP port `3222`)
//! - **GRE** (RFC 2784 / RFC 2890 Generic Routing Encapsulation, IP protocol `47`)
//! - **GTP-U** (3GPP TS 29.281 GPRS Tunneling Protocol User Plane over UDP port `2152`)
//! - **HSRP** (RFC 2281 Cisco Hot Standby Router Protocol over UDP port `1985` / `2029`)
//! - **ICMP / ICMPv6** (RFC 792 / RFC 4443 Internet Control Message Protocol, IP protocol `1` / `58`)
//! - **IGMP** (RFC 2236 / RFC 3376 Internet Group Management Protocol, IP protocol `2`)
//! - **IKEv2** (RFC 7296 Internet Key Exchange Protocol Version 2 over UDP port `500`)
//! - **IP-in-IP** (RFC 2003 / RFC 2473 / RFC 4213 IP-in-IP encapsulation, IP protocol `4` / `41`)
//! - **L2TP** (RFC 2661 L2TPv2 over UDP port `1701` / RFC 3931 L2TPv3 over IP protocol `115`)
//! - **LDP** (RFC 5036 Label Distribution Protocol over TCP/UDP port `646`)
//! - **LISP** (RFC 9300 / RFC 9301 Locator/ID Separation Protocol over UDP ports `4341` / `4342`)
//! - **LSP Ping** (RFC 8029 MPLS Label Switched Path Echo Request/Reply over UDP port `3503`)
//! - **MLD** (RFC 2710 / RFC 3810 Multicast Listener Discovery for IPv6 over ICMPv6 `58`)
//! - **NDP** (RFC 4861 IPv6 Neighbor Discovery Protocol over ICMPv6 `58`)
//! - **NHRP** (RFC 2332 Next Hop Resolution Protocol over GRE / IP protocol `54`)
//! - **OpenFlow** (ONF OpenFlow Switch Protocol v1.3+ over TCP port `6653`)
//! - **OpenVPN** (OpenVPN Wire Protocol over UDP/TCP port `1194`)
//! - **OSPF** (RFC 2328 OSPFv2 / RFC 5340 OSPFv3 over IP protocol `89`)
//! - **PCEP** (RFC 5440 Path Computation Element Communication Protocol over TCP port `4189`)
//! - **PIM** (RFC 7761 Protocol Independent Multicast Sparse Mode, IP protocol `103`)
//! - **RIP** (RFC 2453 RIPv2 over UDP `520` / RFC 2080 RIPng over UDP `521`)
//! - **RPKI-RTR** (RFC 6810 / RFC 8210 RPKI to Router Protocol over TCP port `323`)
//! - **RSVP** (RFC 2205 / RFC 3209 Resource Reservation Protocol over IP protocol `46`)
//! - **SRv6** (RFC 8754 Segment Routing over IPv6 Segment Routing Header, Routing Type `4` / `43`)
//! - **Teredo** (RFC 4380 IPv6-over-IPv4/UDP tunneling over UDP port `3544`)
//! - **VRRP** (RFC 5798 Virtual Router Redundancy Protocol v3, IP protocol `112`)
//! - **VXLAN** (RFC 7348 Virtual eXtensible Local Area Network over UDP port `4789`)
//! - **WireGuard** (Noise_IK cryptographic VPN tunnel over UDP port `51820`)

pub mod ah;
pub mod babel;
pub mod bfd;
pub mod bgp;
pub mod bmp;
pub mod capwap;
pub mod eigrp;
pub mod erspan;
pub mod esp;
pub mod geneve;
pub mod glbp;
pub mod gre;
pub mod gtpu;
pub mod hsrp;
pub mod icmp;
pub mod igmp;
pub mod ikev2;
pub mod ipip;
pub mod ipsec;
pub mod l2tp;
pub mod ldp;
pub mod lisp;
pub mod lspping;
pub mod mld;
pub mod ndp;
pub mod nhrp;
pub mod openflow;
pub mod openvpn;
pub mod ospf;
pub mod pcep;
pub mod pim;
pub mod rip;
pub mod rpkirtr;
pub mod rsvp;
pub mod srv6;
pub mod teredo;
pub mod vrrp;
pub mod vxlan;
pub mod wireguard;

#[doc(inline)]
pub use ah::*;
#[doc(inline)]
pub use babel::*;
#[doc(inline)]
pub use bfd::*;
#[doc(inline)]
pub use bgp::*;
#[doc(inline)]
pub use bmp::*;
#[doc(inline)]
pub use capwap::*;
#[doc(inline)]
pub use eigrp::*;
#[doc(inline)]
pub use erspan::*;
#[doc(inline)]
pub use esp::*;
#[doc(inline)]
pub use geneve::*;
#[doc(inline)]
pub use glbp::*;
#[doc(inline)]
pub use gre::*;
#[doc(inline)]
pub use gtpu::*;
#[doc(inline)]
pub use hsrp::*;
#[doc(inline)]
pub use icmp::*;
#[doc(inline)]
pub use igmp::*;
#[doc(inline)]
pub use ikev2::*;
#[doc(inline)]
pub use ipip::*;
#[doc(inline)]
pub use ipsec::*;
#[doc(inline)]
pub use l2tp::*;
#[doc(inline)]
pub use ldp::*;
#[doc(inline)]
pub use lisp::*;
#[doc(inline)]
pub use lspping::*;
#[doc(inline)]
pub use mld::*;
#[doc(inline)]
pub use ndp::*;
#[doc(inline)]
pub use nhrp::*;
#[doc(inline)]
pub use openflow::*;
#[doc(inline)]
pub use openvpn::*;
#[doc(inline)]
pub use ospf::*;
#[doc(inline)]
pub use pcep::*;
#[doc(inline)]
pub use pim::*;
#[doc(inline)]
pub use rip::*;
#[doc(inline)]
pub use rpkirtr::*;
#[doc(inline)]
pub use rsvp::*;
#[doc(inline)]
pub use srv6::*;
#[doc(inline)]
pub use teredo::*;
#[doc(inline)]
pub use vrrp::*;
#[doc(inline)]
pub use vxlan::*;
#[doc(inline)]
pub use wireguard::*;

/// Re-export MPLS specification from L2 for backwards compatibility.
#[doc(inline)]
pub use crate::ast::l2::mpls::MplsSpec;

/// Layer 3 IPv4 (RFC 791) and IPv6 (RFC 8200) packet header modifiers applied to any frame statement.
///
/// Syntax mapping: `[ttl <0..255>] [dscp <0..63>] [ecn <0..3>] [flowlabel <0..1048575>] [ipid <u32>] [df] [mf] [fragoffset <u16>] [routeralert] [badipchecksum]`
#[doc(alias = "IPv4")]
#[doc(alias = "IPv6")]
#[doc(alias = "dscp")]
#[doc(alias = "ttl")]
#[doc(alias = "routeralert")]
#[doc(alias = "badipchecksum")]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct L3Modifiers {
    /// IPv4 Time-to-Live or IPv6 Hop Limit (`ttl <0..=255>`, default `64`).
    pub ttl: Option<u8>,
    /// 6-bit Differentiated Services Code Point (`dscp <0..=63>`, RFC 2474, default `0`).
    pub dscp: Option<u8>,
    /// 2-bit Explicit Congestion Notification (`ecn <0..=3>`, RFC 3168, default `0`).
    pub ecn: Option<u8>,
    /// 20-bit IPv6 Flow Label (`flowlabel <0..=0xFFFFF>`, RFC 6437, default `0`).
    pub flowlabel: Option<u32>,
    /// IPv4 16-bit Identification (`0..=65535`) or IPv6 32-bit Fragment Identification (`ipid <u32>`).
    pub ipid: Option<u32>,
    /// IPv4 Don't Fragment flag (`df`, bit 1 of the IPv4 Flags field).
    pub df: bool,
    /// IPv4 More Fragments flag (`mf`, bit 2 of the IPv4 Flags field).
    pub mf: bool,
    /// 13-bit IPv4 Fragment Offset in 8-octet units (`fragoffset <0..=8191>`).
    pub frag_offset: Option<u16>,
    /// Emits RFC 2113 IPv4 Router Alert option (`0x94040000`) or RFC 2711 IPv6 Hop-by-Hop Router Alert (`NextHeader = 0`).
    pub router_alert: bool,
    /// Intentionally corrupts the IPv4 header checksum for negative IDS/stack testing (`badipchecksum`).
    pub bad_ip_checksum: bool,
}

// Extended v3.8.0 L3 protocols
pub mod aggfrag;
pub mod amt;
pub mod ancp;
pub mod aodv;
pub mod arubaadp;
pub mod asap;
pub mod autorp;
pub mod ax25;
pub mod ax4000ip;
pub mod ayiya;
pub mod batgw;
pub mod batman;
pub mod batvis;
pub mod cbt;
pub mod chaos;
pub mod cltp;
pub mod cpha;
pub mod dhcpfo;
pub mod dlep;
pub mod dsr;
pub mod dvmrp;
pub mod egp;
pub mod etherip;
pub mod ethoverip;
pub mod fcipproto;
pub mod ggp;
pub mod gue;
pub mod hip;
pub mod hmp;
pub mod homa;
pub mod hopopt;
pub mod idpr;
pub mod idprcmtp;
pub mod idrp;
pub mod ifmp;
pub mod igap;
pub mod igrp;
pub mod il;
pub mod ilnp;
pub mod ipcomp;
pub mod ipv6frag;
pub mod ipv6nonxt;
pub mod ipv6opts;
pub mod ipv6route;
pub mod ipxinip;
pub mod irtp;
pub mod isakmp;
pub mod isisipv4;
pub mod isotp4;
pub mod jmirror;
pub mod lisptcp;
pub mod mactelnet;
pub mod manet;
pub mod mip;
pub mod mipv6;
pub mod mndp;
pub mod mobile;
pub mod mplsinip;
pub mod mplsinudp;
pub mod msdp;
pub mod msnip;
pub mod mtp;
pub mod mux;
pub mod ncs;
pub mod netblt;
pub mod norm;
pub mod nvgre;
pub mod nvp2;
pub mod olsr;
pub mod papi;
pub mod pgm;
pub mod ple;
pub mod portcontrol;
pub mod pup;
pub mod rawip;
pub mod rfc1241encap;
pub mod rfc908rdp;
pub mod rgmp;
pub mod rohcinip;
pub mod rsvpe2ei;
pub mod scps;
pub mod sdrp;
pub mod shim6;
pub mod sixlowpaneth;
pub mod skipproto;
pub mod sscopmce;
pub mod st2;
pub mod stt;
pub mod swipe;
pub mod tcpencap;
pub mod udpencap;
pub mod vinesfrp;
pub mod vmtp;
pub mod vxlangpe;
pub mod wccp;
pub mod wesp;
pub mod wlccp;
pub mod xip;
pub mod xnet;
pub mod xtp;

#[doc(inline)]
pub use amt::*;
#[doc(inline)]
pub use ancp::*;
#[doc(inline)]
pub use aodv::*;
#[doc(inline)]
pub use arubaadp::*;
#[doc(inline)]
pub use asap::*;
#[doc(inline)]
pub use autorp::*;
#[doc(inline)]
pub use ax25::*;
#[doc(inline)]
pub use ayiya::*;
#[doc(inline)]
pub use batman::*;
#[doc(inline)]
pub use cpha::*;
#[doc(inline)]
pub use dhcpfo::*;
#[doc(inline)]
pub use dlep::*;
#[doc(inline)]
pub use dsr::*;
#[doc(inline)]
pub use dvmrp::*;
#[doc(inline)]
pub use etherip::*;
#[doc(inline)]
pub use ethoverip::*;
#[doc(inline)]
pub use hip::*;
#[doc(inline)]
pub use igrp::*;
#[doc(inline)]
pub use ipcomp::*;
#[doc(inline)]
pub use jmirror::*;
#[doc(inline)]
pub use mactelnet::*;
#[doc(inline)]
pub use mip::*;
#[doc(inline)]
pub use mipv6::*;
#[doc(inline)]
pub use mndp::*;
#[doc(inline)]
pub use mplsinip::*;
#[doc(inline)]
pub use mplsinudp::*;
#[doc(inline)]
pub use msdp::*;
#[doc(inline)]
pub use olsr::*;
#[doc(inline)]
pub use papi::*;
#[doc(inline)]
pub use pgm::*;
#[doc(inline)]
pub use portcontrol::*;
#[doc(inline)]
pub use rgmp::*;
#[doc(inline)]
pub use shim6::*;
#[doc(inline)]
pub use vinesfrp::*;
#[doc(inline)]
pub use wccp::*;
#[doc(inline)]
pub use wlccp::*;
#[doc(inline)]
pub use xtp::*;

// Extended 1,175-protocol AST modules
#[doc(inline)]
pub use aggfrag::*;
#[doc(inline)]
pub use ax4000ip::*;
#[doc(inline)]
pub use batgw::*;
#[doc(inline)]
pub use batvis::*;
#[doc(inline)]
pub use cbt::*;
#[doc(inline)]
pub use chaos::*;
#[doc(inline)]
pub use cltp::*;
#[doc(inline)]
pub use egp::*;
#[doc(inline)]
pub use fcipproto::*;
#[doc(inline)]
pub use ggp::*;
#[doc(inline)]
pub use gue::*;
#[doc(inline)]
pub use hmp::*;
#[doc(inline)]
pub use homa::*;
#[doc(inline)]
pub use hopopt::*;
#[doc(inline)]
pub use idpr::*;
#[doc(inline)]
pub use idprcmtp::*;
#[doc(inline)]
pub use idrp::*;
#[doc(inline)]
pub use ifmp::*;
#[doc(inline)]
pub use igap::*;
#[doc(inline)]
pub use il::*;
#[doc(inline)]
pub use ilnp::*;
#[doc(inline)]
pub use ipv6frag::*;
#[doc(inline)]
pub use ipv6nonxt::*;
#[doc(inline)]
pub use ipv6opts::*;
#[doc(inline)]
pub use ipv6route::*;
#[doc(inline)]
pub use ipxinip::*;
#[doc(inline)]
pub use irtp::*;
#[doc(inline)]
pub use isakmp::*;
#[doc(inline)]
pub use isisipv4::*;
#[doc(inline)]
pub use isotp4::*;
#[doc(inline)]
pub use lisptcp::*;
#[doc(inline)]
pub use manet::*;
#[doc(inline)]
pub use mobile::*;
#[doc(inline)]
pub use msnip::*;
#[doc(inline)]
pub use mtp::*;
#[doc(inline)]
pub use mux::*;
#[doc(inline)]
pub use ncs::*;
#[doc(inline)]
pub use netblt::*;
#[doc(inline)]
pub use norm::*;
#[doc(inline)]
pub use nvgre::*;
#[doc(inline)]
pub use nvp2::*;
#[doc(inline)]
pub use ple::*;
#[doc(inline)]
pub use pup::*;
#[doc(inline)]
pub use rawip::*;
#[doc(inline)]
pub use rfc908rdp::*;
#[doc(inline)]
pub use rfc1241encap::*;
#[doc(inline)]
pub use rohcinip::*;
#[doc(inline)]
pub use rsvpe2ei::*;
#[doc(inline)]
pub use scps::*;
#[doc(inline)]
pub use sdrp::*;
#[doc(inline)]
pub use sixlowpaneth::*;
#[doc(inline)]
pub use skipproto::*;
#[doc(inline)]
pub use sscopmce::*;
#[doc(inline)]
pub use st2::*;
#[doc(inline)]
pub use stt::*;
#[doc(inline)]
pub use swipe::*;
#[doc(inline)]
pub use tcpencap::*;
#[doc(inline)]
pub use udpencap::*;
#[doc(inline)]
pub use vmtp::*;
#[doc(inline)]
pub use vxlangpe::*;
#[doc(inline)]
pub use wesp::*;
#[doc(inline)]
pub use xip::*;
#[doc(inline)]
pub use xnet::*;
