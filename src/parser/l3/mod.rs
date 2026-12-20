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
