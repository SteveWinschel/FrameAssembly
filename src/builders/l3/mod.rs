//! Layer 3 Network, Routing, Tunneling, Redundancy, and Security protocol wire builders.
//!
//! This module contains the deterministic wire-format packet encoders for all 39 Layer 3
//! network, overlay tunneling, first-hop redundancy, dynamic routing, wireless, MPLS, and VPN
//! protocols supported by the FrameAssembly compiler backend (across 38 modules, with [`ipsec`]
//! serving both `ipsec` and `esp`):
//! - **AH** (`build_ipsec_ah_payload`, RFC 4302 over IP protocol `51`)
//! - **Babel** (`build_babel_payload`, RFC 8966 over UDP port `6696`)
//! - **BFD / S-BFD** (`build_bfd_payload`, RFC 5880 / RFC 7880 over UDP `3784` / `7784`)
//! - **BGP** (`build_bgp_payload`, RFC 4271 over TCP port `179`)
//! - **BMP** (`build_bmp_payload`, RFC 7854 over TCP port `1790`)
//! - **CAPWAP** (`build_capwap_payload`, RFC 5415 over UDP ports `5246` / `5247`)
//! - **EIGRP** (`build_eigrp_payload`, RFC 7868 over IP protocol `88`)
//! - **ERSPAN** (`build_erspan_payload`, GRE protocol `0x88BE` / `0x22EB` over IP protocol `47`)
//! - **ESP / IPsec** (`build_ipsec_esp_payload` in [`ipsec`], RFC 4303 over IP protocol `50`)
//! - **GENEVE** (`build_geneve_payload`, RFC 8926 over UDP port `6081`)
//! - **GLBP** (`build_glbp_payload`, Cisco GLBP over UDP port `3222`)
//! - **GRE** (`build_gre_payload`, RFC 2784 / RFC 2890 over IP protocol `47`)
//! - **GTP-U** (`build_gtpu_payload`, 3GPP TS 29.281 over UDP port `2152`)
//! - **HSRP** (`build_hsrp_payload`, RFC 2281 over UDP port `1985` / `2029`)
//! - **ICMP / ICMPv6** (`build_icmp_payload`, RFC 792 / RFC 4443 over IP protocol `1` / `58`)
//! - **IGMP** (`build_igmp_payload`, RFC 2236 / RFC 3376 over IP protocol `2`)
//! - **IKEv2** (`build_ikev2_payload`, RFC 7296 over UDP port `500`)
//! - **IP-in-IP** (`build_ipip_payload`, RFC 2003 / RFC 2473 over IP protocol `4` / `41`)
//! - **L2TP** (`build_l2tp_payload`, RFC 2661 / RFC 3931 over UDP `1701` or IP protocol `115`)
//! - **LDP** (`build_ldp_payload`, RFC 5036 over TCP/UDP port `646`)
//! - **LISP** (`build_lisp_payload`, RFC 9300 / RFC 9301 over UDP port `4341` / `4342`)
//! - **LSP Ping** (`build_lspping_payload`, RFC 8029 over UDP port `3503`)
//! - **MLD** (`build_mld_payload`, RFC 2710 / RFC 3810 over ICMPv6 `58`)
//! - **NDP** (`build_ndp_payload`, RFC 4861 over ICMPv6 `58`)
//! - **NHRP** (`build_nhrp_payload`, RFC 2332 over GRE / IP protocol `54`)
//! - **OpenFlow** (`build_openflow_payload`, ONF OpenFlow v1.3+ over TCP port `6653`)
//! - **OpenVPN** (`build_openvpn_payload`, OpenVPN over UDP/TCP port `1194`)
//! - **OSPF** (`build_ospf_payload`, RFC 2328 / RFC 5340 over IP protocol `89`)
//! - **PCEP** (`build_pcep_payload`, RFC 5440 over TCP port `4189`)
//! - **PIM** (`build_pim_payload`, RFC 7761 over IP protocol `103`)
//! - **RIP** (`build_rip_payload`, RFC 2453 / RFC 2080 over UDP port `520` / `521`)
//! - **RPKI-RTR** (`build_rpkirtr_payload`, RFC 6810 / RFC 8210 over TCP port `323`)
//! - **RSVP** (`build_rsvp_payload`, RFC 2205 / RFC 3209 over IP protocol `46`)
//! - **SRv6** (`build_srv6_payload`, RFC 8754 IPv6 Segment Routing Header over IP protocol `43`)
//! - **Teredo** (`build_teredo_payload`, RFC 4380 IPv6-over-UDP tunneling over UDP port `3544`)
//! - **VRRP** (`build_vrrp_payload`, RFC 5798 over IP protocol `112`)
//! - **VXLAN** (`build_vxlan_payload`, RFC 7348 over UDP port `4789`)
//! - **WireGuard** (`build_wireguard_payload`, Noise_IK VPN over UDP port `51820`)

pub mod ah;
pub mod babel;
pub mod bfd;
pub mod bgp;
pub mod bmp;
pub mod capwap;
pub mod eigrp;
pub mod erspan;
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

// Extended v3.8.0 L3 builders
pub mod amt;
pub mod ancp;
pub mod aodv;
pub mod arubaadp;
pub mod asap;
pub mod autorp;
pub mod ax25;
pub mod ayiya;
pub mod batman;
pub mod cpha;
pub mod dhcpfo;
pub mod dlep;
pub mod dsr;
pub mod dvmrp;
pub mod etherip;
pub mod ethoverip;
pub mod hip;
pub mod igrp;
pub mod ipcomp;
pub mod jmirror;
pub mod mactelnet;
pub mod mip;
pub mod mipv6;
pub mod mndp;
pub mod mplsinip;
pub mod mplsinudp;
pub mod msdp;
pub mod olsr;
pub mod papi;
pub mod pgm;
pub mod portcontrol;
pub mod rgmp;
pub mod shim6;
pub mod vinesfrp;
pub mod wccp;
pub mod wlccp;
pub mod xtp;

// Extended 1,175-protocol builder modules
pub mod aggfrag;
pub mod ax4000ip;
pub mod batgw;
pub mod batvis;
pub mod cbt;
pub mod chaos;
pub mod cltp;
pub mod egp;
pub mod fcipproto;
pub mod ggp;
pub mod gue;
pub mod hmp;
pub mod homa;
pub mod hopopt;
pub mod idpr;
pub mod idprcmtp;
pub mod idrp;
pub mod ifmp;
pub mod igap;
pub mod il;
pub mod ilnp;
pub mod ipv6frag;
pub mod ipv6nonxt;
pub mod ipv6opts;
pub mod ipv6route;
pub mod ipxinip;
pub mod irtp;
pub mod isakmp;
pub mod isisipv4;
pub mod isotp4;
pub mod lisptcp;
pub mod manet;
pub mod mobile;
pub mod msnip;
pub mod mtp;
pub mod mux;
pub mod ncs;
pub mod netblt;
pub mod norm;
pub mod nvgre;
pub mod nvp2;
pub mod ple;
pub mod pup;
pub mod rawip;
pub mod rfc1241encap;
pub mod rfc908rdp;
pub mod rohcinip;
pub mod rsvpe2ei;
pub mod scps;
pub mod sdrp;
pub mod sixlowpaneth;
pub mod skipproto;
pub mod sscopmce;
pub mod st2;
pub mod stt;
pub mod swipe;
pub mod tcpencap;
pub mod udpencap;
pub mod vmtp;
pub mod vxlangpe;
pub mod wesp;
pub mod xip;
pub mod xnet;

mod dispatch_ip_a_m;
mod dispatch_ip_n_z;
mod dispatch_stream;

pub(crate) use dispatch_stream::build_ext_l3_stream;

/// Attempts to build a complete Ethernet frame for any extended raw-IP or UDP Layer 3 protocol.
pub(crate) fn try_build_ext_l3_packet(
    stmt: &crate::ast::FrameStatement<'_>,
    ctx: &crate::builders::WireContext<'_>,
    payload_bytes: &[u8],
    src_port: u16,
    dst_port: u16,
    seq: Option<u32>,
    ack_num: Option<u32>,
) -> Option<Result<alloc::vec::Vec<u8>, alloc::string::String>> {
    dispatch_ip_a_m::try_build_l3_ip_a_m(stmt, ctx, payload_bytes, src_port, dst_port, seq, ack_num)
        .or_else(|| {
            dispatch_ip_n_z::try_build_l3_ip_n_z(
                stmt,
                ctx,
                payload_bytes,
                src_port,
                dst_port,
                seq,
                ack_num,
            )
        })
}
