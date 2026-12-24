//! Layer 3 network-layer, routing, tunneling, and control-plane field parsers for FrameAssembly.
//!
//! This module coordinates syntactic combinators for Layer 3 network headers (`dscp`, `ecn`,
//! `ttl`, `flowlabel`, `ipid`, `df`, `mf`, `fragoffset`, `nextheader`) and all 39 network-layer,
//! tunneling, security, wireless, and routing protocols: `icmp`, `ndp`, `igmp`, `mld`, `gre`,
//! `vxlan`, `geneve`, `ipsec`, `esp`, `ah`, `ikev2`, `wireguard`, `ospf`, `bgp`, `rip`, `vrrp`,
//! `hsrp`, `pim`, `bfd`, `openflow`, `ipip`, `srv6`, `erspan`, `rsvp`, `ldp`, `bmp`, `rpkirtr`,
//! `l2tp`, `lisp`, `glbp`, `gtpu`, `eigrp`, `pcep`, `nhrp`, `babel`, `capwap`, `openvpn`,
//! `lspping`, and `teredo`.

use winnow::ModalResult as PResult;
use winnow::combinator::alt;
use winnow::prelude::*;

use crate::parser::{ParsedField, Stream};

pub(crate) mod ah;
pub(crate) mod babel;
pub(crate) mod bfd;
pub(crate) mod bgp;
pub(crate) mod bmp;
pub(crate) mod capwap;
pub(crate) mod eigrp;
pub(crate) mod erspan;
pub(crate) mod esp;
pub(crate) mod geneve;
pub(crate) mod glbp;
pub(crate) mod gre;
pub(crate) mod gtpu;
pub(crate) mod hsrp;
pub(crate) mod icmp;
pub(crate) mod igmp;
pub(crate) mod ikev2;
pub(crate) mod ipip;
pub(crate) mod ipsec;
pub(crate) mod l2tp;
pub(crate) mod ldp;
pub(crate) mod lisp;
pub(crate) mod lspping;
pub(crate) mod mld;
pub(crate) mod ndp;
pub(crate) mod nhrp;
pub(crate) mod openflow;
pub(crate) mod openvpn;
pub(crate) mod ospf;
pub(crate) mod pcep;
pub(crate) mod pim;
pub(crate) mod rip;
pub(crate) mod rpkirtr;
pub(crate) mod rsvp;
pub(crate) mod srv6;
pub(crate) mod teredo;
pub(crate) mod vrrp;
pub(crate) mod vxlan;
pub(crate) mod wireguard;

pub(crate) use ah::*;
pub(crate) use babel::*;
pub(crate) use bfd::*;
pub(crate) use bgp::*;
pub(crate) use bmp::*;
pub(crate) use capwap::*;
pub(crate) use eigrp::*;
pub(crate) use erspan::*;
pub(crate) use esp::*;
pub(crate) use geneve::*;
pub(crate) use glbp::*;
pub(crate) use gre::*;
pub(crate) use gtpu::*;
pub(crate) use hsrp::*;
pub(crate) use icmp::*;
pub(crate) use igmp::*;
pub(crate) use ikev2::*;
pub(crate) use ipip::*;
pub(crate) use ipsec::*;
pub(crate) use l2tp::*;
pub(crate) use ldp::*;
pub(crate) use lisp::*;
pub(crate) use lspping::*;
pub(crate) use mld::*;
pub(crate) use ndp::*;
pub(crate) use nhrp::*;
pub(crate) use openflow::*;
pub(crate) use openvpn::*;
pub(crate) use ospf::*;
pub(crate) use pcep::*;
pub(crate) use pim::*;
pub(crate) use rip::*;
pub(crate) use rpkirtr::*;
pub(crate) use rsvp::*;
pub(crate) use srv6::*;
pub(crate) use teredo::*;
pub(crate) use vrrp::*;
pub(crate) use vxlan::*;
pub(crate) use wireguard::*;

/// Parses core Layer 3 protocol fields (`<= 8` `alt` arms; universal L3 headers run first).
pub(crate) fn parse_legacy_l3_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    alt((
        alt((
            parse_icmp_field,
            parse_ndp_field,
            parse_igmp_field,
            parse_mld_field,
            parse_gre_field,
            parse_vxlan_field,
            parse_geneve_field,
            parse_ipsec_field,
        )),
        alt((
            parse_esp_field,
            parse_ah_field,
            parse_ikev2_field,
            parse_wireguard_field,
            parse_ospf_field,
            parse_bgp_field,
            parse_rip_field,
            parse_vrrp_field,
        )),
        alt((
            parse_hsrp_field,
            parse_pim_field,
            parse_bfd_field,
            parse_openflow_field,
        )),
    ))
    .parse_next(input)
}

/// Parses extended Layer 3 routing, MPLS signaling, and tunneling protocol fields (`<= 8` `alt` arms).
pub(crate) fn parse_ext_l3_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        alt((
            parse_ipip_field,
            parse_srv6_field,
            parse_erspan_field,
            parse_rsvp_field,
            parse_ldp_field,
            parse_bmp_field,
            parse_rpkirtr_field,
            parse_l2tp_field,
        )),
        alt((
            parse_lisp_field,
            parse_glbp_field,
            parse_gtpu_field,
            parse_eigrp_field,
            parse_pcep_field,
            parse_nhrp_field,
            parse_babel_field,
            parse_capwap_field,
        )),
        alt((parse_openvpn_field, parse_lspping_field, parse_teredo_field)),
    ))
    .parse_next(input)
}

// Extended v3.8.0 L3 parsers
pub(crate) mod amt;
pub(crate) mod ancp;
pub(crate) mod aodv;
pub(crate) mod arubaadp;
pub(crate) mod asap;
pub(crate) mod autorp;
pub(crate) mod ax25;
pub(crate) mod ayiya;
pub(crate) mod batman;
pub(crate) mod cpha;
pub(crate) mod dhcpfo;
pub(crate) mod dlep;
pub(crate) mod dsr;
pub(crate) mod dvmrp;
pub(crate) mod etherip;
pub(crate) mod ethoverip;
pub(crate) mod hip;
pub(crate) mod igrp;
pub(crate) mod ipcomp;
pub(crate) mod jmirror;
pub(crate) mod mactelnet;
pub(crate) mod mip;
pub(crate) mod mipv6;
pub(crate) mod mndp;
pub(crate) mod mplsinip;
pub(crate) mod mplsinudp;
pub(crate) mod msdp;
pub(crate) mod olsr;
pub(crate) mod papi;
pub(crate) mod pgm;
pub(crate) mod portcontrol;
pub(crate) mod rgmp;
pub(crate) mod shim6;
pub(crate) mod vinesfrp;
pub(crate) mod wccp;
pub(crate) mod wlccp;
pub(crate) mod xtp;

// Extended 1,175-protocol parser modules
pub(crate) mod aggfrag;
pub(crate) mod ax4000ip;
pub(crate) mod batgw;
pub(crate) mod batvis;
pub(crate) mod cbt;
pub(crate) mod chaos;
pub(crate) mod cltp;
pub(crate) mod egp;
pub(crate) mod fcipproto;
pub(crate) mod ggp;
pub(crate) mod gue;
pub(crate) mod hmp;
pub(crate) mod homa;
pub(crate) mod hopopt;
pub(crate) mod idpr;
pub(crate) mod idprcmtp;
pub(crate) mod idrp;
pub(crate) mod ifmp;
pub(crate) mod igap;
pub(crate) mod il;
pub(crate) mod ilnp;
pub(crate) mod ipv6frag;
pub(crate) mod ipv6nonxt;
pub(crate) mod ipv6opts;
pub(crate) mod ipv6route;
pub(crate) mod ipxinip;
pub(crate) mod irtp;
pub(crate) mod isakmp;
pub(crate) mod isisipv4;
pub(crate) mod isotp4;
pub(crate) mod lisptcp;
pub(crate) mod manet;
pub(crate) mod mobile;
pub(crate) mod msnip;
pub(crate) mod mtp;
pub(crate) mod mux;
pub(crate) mod ncs;
pub(crate) mod netblt;
pub(crate) mod norm;
pub(crate) mod nvgre;
pub(crate) mod nvp2;
pub(crate) mod ple;
pub(crate) mod pup;
pub(crate) mod rawip;
pub(crate) mod rfc1241encap;
pub(crate) mod rfc908rdp;
pub(crate) mod rohcinip;
pub(crate) mod rsvpe2ei;
pub(crate) mod scps;
pub(crate) mod sdrp;
pub(crate) mod sixlowpaneth;
pub(crate) mod skipproto;
pub(crate) mod sscopmce;
pub(crate) mod st2;
pub(crate) mod stt;
pub(crate) mod swipe;
pub(crate) mod tcpencap;
pub(crate) mod udpencap;
pub(crate) mod vmtp;
pub(crate) mod vxlangpe;
pub(crate) mod wesp;
pub(crate) mod xip;
pub(crate) mod xnet;

pub(crate) mod dispatch;
