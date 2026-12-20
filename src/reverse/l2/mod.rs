//! Layer 2 data-link framing and protocol PCAP-to-`.frasm` decompilers.
//!
//! This module implements the Stage 2 entry point ([`dissect_packet`]) and all 34 Layer 2 protocol
//! decompilers for FrameAssembly's PCAP and PCAPNG to `.frasm` reverse decompiler:
//! - Outer tag, multi-label stack, 802.3 LLC/SNAP, and IEEE 802.3 FCS detectors: [`vlan`] (IEEE
//!   802.1Q `0x8100` / `0x9100`), [`qinq`] (IEEE 802.1ad `0x88A8`), and [`mpls`] (RFC 3032 multi-label
//!   `0x8847` / `0x8848` stacks and RFC 4448 EoMPLS control words).
//! - Native Layer 2 control, discovery, redundancy, TSN, SAN, security, tunneling, and industrial
//!   protocols: [`arp`] (`0x0806`), [`avtp`] (`0x22F0`), [`lldp`] (`0x88CC`), [`stp`] (`0x424203`),
//!   [`lacp`] (`0x8809`), [`eapol`] (`0x888E`), [`cdp`] (`0x2000`), [`cfm`] (`0x8902`), [`dtp`]
//!   (`0x2004`), [`efmoam`] (`0x8809`), [`epl`] (`0x88AB`), [`fcoe`] (`0x8906`), [`fip`]
//!   (`0x8914`), [`gptp`] (`0x88F7`), [`hsr`] (`0x892F`), [`isis`] (`0xFEFE03`), [`macsec`]
//!   (`0x88E5`), [`mka`] (`0x888E`), [`mrp`] (`0x88E3`), [`pfc`] (`0x8808`), [`pppoe`]
//!   (`0x8863` / `0x8864`), [`prp`] (`0x88FB`), [`nsh`] (`0x894F`), [`profinet`] (`0x8892` + UDP
//!   `34964`), [`goose`] (`0x88B8`), [`rtag`] (`0xF1C1`), [`sercosiii`] (`0x88CD`), [`sv`]
//!   (`0x88BA`), [`udld`] (`0x0111`), [`vtp`] (`0x2003`), and [`ethercat`] (`0x88A4` + UDP `34980`).
//! - Guards fragmented IPv4/IPv6 packets (`frag_offset > 0`) against L4 dissection and delegates
//!   unfragmented IPv4/IPv6 headers and payloads to [`crate::reverse::l3`], [`crate::reverse::l4`],
//!   and [`crate::reverse::l7`].

pub(crate) mod arp;
pub(crate) mod avtp;
pub(crate) mod cdp;
pub(crate) mod cfm;
pub(crate) mod dtp;
pub(crate) mod eapol;
pub(crate) mod efmoam;
pub(crate) mod epl;
pub(crate) mod ethercat;
pub(crate) mod fcoe;
pub(crate) mod fip;
pub(crate) mod goose;
pub(crate) mod gptp;
pub(crate) mod hsr;
pub(crate) mod isis;
pub(crate) mod lacp;
pub(crate) mod lldp;
pub(crate) mod macsec;
pub(crate) mod mka;
pub(crate) mod mpls;
pub(crate) mod mrp;
pub(crate) mod nsh;
pub(crate) mod pfc;
pub(crate) mod pppoe;
pub(crate) mod profinet;
pub(crate) mod prp;
pub(crate) mod qinq;
pub(crate) mod rtag;
pub(crate) mod sercosiii;
pub(crate) mod stp;
pub(crate) mod sv;
pub(crate) mod udld;
pub(crate) mod vlan;
pub(crate) mod vtp;

use alloc::string::String;
use alloc::vec::Vec;
use core::net::IpAddr;

use crate::ast::{L2Modifiers, L3Modifiers, L4Modifiers, Protocol, TransportProto};
use crate::reverse::container::NormalizedFrame;
use crate::reverse::{DissectedPacket, ProtocolDissection};

#[allow(unused_imports)]
pub(crate) use crate::reverse::{
    be_u16, be_u32, be_u64, bytes_to_hex_lower, escape_frasm_string, format_mac_lower, ipv4_at,
    ipv6_at, le_u32, mac_at, push_hex, push_if, push_ip_if, push_mac_if, push_str_if, sd, sd_tp,
    src_v4_or,
};

/// Dissects a normalized Ethernet II / IEEE 802.3 frame across Layers 2, 3, 4, and 7.
pub(crate) fn dissect_packet(frame: NormalizedFrame) -> DissectedPacket {
    let bytes = frame.eth_bytes.as_slice();
    let fcs = frame.fcs;
    let bad_fcs = frame.bad_fcs;

    let dst_mac = if bytes.len() >= 6 {
        mac_at(bytes, 0)
    } else {
        [0; 6]
    };
    let src_mac = if bytes.len() >= 12 {
        mac_at(bytes, 6)
    } else {
        [0; 6]
    };
    let mut ethertype = if bytes.len() >= 14 {
        be_u16(bytes, 12)
    } else {
        0x88B5
    };
    let mut offset = 14usize.min(bytes.len());

    let mut l2 = L2Modifiers {
        fcs,
        bad_fcs,
        ..L2Modifiers::default()
    };

    // 1. Peel stacked IEEE 802.1ad QinQ or 802.1Q VLAN tags.
    let (mut outer_pcp, mut outer_dei) =
        vlan::peel_vlan_or_qinq(bytes, &mut ethertype, &mut offset, &mut l2);

    // 2. Peel RFC 3032 multi-label MPLS shim stack (`0x8847` / `0x8848`) and optional EoMPLS CW.
    mpls::peel_mpls(bytes, dst_mac, &mut ethertype, &mut offset, &mut l2);

    // 3. Handle IEEE 802.3 length framing and RFC 1042 802.2 LLC/SNAP headers.
    let mut l2_end = bytes.len();
    let mut cisco_pid: Option<u16> = None;
    let mut is_isis = false;
    if ethertype <= 1500 {
        let end = offset
            .saturating_add(usize::from(ethertype))
            .min(bytes.len());
        l2_end = end;
        if end >= offset + 8 && bytes[offset..offset + 6] == [0xAA, 0xAA, 0x03, 0x00, 0x00, 0x0C] {
            cisco_pid = Some(be_u16(bytes, offset + 6));
            offset += 8;
        } else if end >= offset + 3 && bytes[offset..offset + 3] == [0xFE, 0xFE, 0x03] {
            is_isis = true;
            offset += 3;
        } else if end >= offset + 8
            && bytes[offset..offset + 6] == [0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00]
        {
            ethertype = be_u16(bytes, offset + 6);
            offset += 8;
            if l2.vlan.is_none()
                && l2.qinq.is_none()
                && matches!(ethertype, 0x88A8 | 0x8100 | 0x9100)
            {
                let (nested_pcp, nested_dei) =
                    vlan::peel_vlan_or_qinq(bytes, &mut ethertype, &mut offset, &mut l2);
                if outer_pcp == 0 && outer_dei == 0 {
                    outer_pcp = nested_pcp;
                    outer_dei = nested_dei;
                }
            }
            if l2.mpls_stack.is_empty() && matches!(ethertype, 0x8847 | 0x8848) {
                mpls::peel_mpls(bytes, dst_mac, &mut ethertype, &mut offset, &mut l2);
            }
        }
    }

    let inner_ethertype = ethertype;
    let l2_slice = &bytes[offset.min(l2_end)..l2_end];
    let l2_payload = l2_slice.to_vec();
    let (mut src_ip, mut dst_ip, mut has_ip_header, mut ip_proto) = (None, None, false, None);
    let (mut l3, mut l4) = (L3Modifiers::default(), L4Modifiers::default());
    let (mut seq, mut ack_num, mut win) = (None, None, None);
    let mut l4_payload: Vec<u8> = l2_payload.clone();
    let mut l3_body: Option<&[u8]> = None;

    // 4. Parse IPv4 (0x0800) or IPv6 (0x86DD) L3 header including options and extension chains.
    if ethertype == 0x0800
        && let Some(v4) = crate::reverse::l3::ip::extract_ipv4_l3(l2_slice)
    {
        has_ip_header = true;
        src_ip = Some(IpAddr::V4(v4.src_ip));
        dst_ip = Some(IpAddr::V4(v4.dst_ip));
        ip_proto = Some(v4.protocol);
        l3 = L3Modifiers {
            ttl: Some(v4.ttl),
            dscp: (v4.dscp != 0).then_some(v4.dscp),
            ecn: (v4.ecn != 0).then_some(v4.ecn),
            flowlabel: None,
            ipid: (v4.ipid != 0).then_some(v4.ipid),
            df: v4.df,
            mf: v4.mf,
            frag_offset: (v4.frag_offset != 0).then_some(v4.frag_offset),
            router_alert: v4.router_alert,
            bad_ip_checksum: v4.bad_ip_checksum,
        };
        l3_body = Some(v4.payload);
    } else if ethertype == 0x86DD
        && let Some(v6) = crate::reverse::l3::ipv6::extract_ipv6_l3(l2_slice)
    {
        has_ip_header = true;
        src_ip = Some(IpAddr::V6(v6.src_ip));
        dst_ip = Some(IpAddr::V6(v6.dst_ip));
        ip_proto = Some(v6.next_header);
        l3 = L3Modifiers {
            ttl: Some(v6.ttl),
            dscp: (v6.dscp != 0).then_some(v6.dscp),
            ecn: (v6.ecn != 0).then_some(v6.ecn),
            flowlabel: (v6.flowlabel != 0).then_some(v6.flowlabel),
            ipid: v6.ipid,
            df: false,
            mf: v6.mf,
            frag_offset: (v6.frag_offset != 0).then_some(v6.frag_offset),
            router_alert: v6.router_alert,
            ..L3Modifiers::default()
        };
        l3_body = Some(v6.payload);
    }

    let dissection = if let (true, Some(proto), Some(ip_body)) = (has_ip_header, ip_proto, l3_body)
    {
        let is_ipv6 = matches!(src_ip, Some(IpAddr::V6(_)));
        let ep_ctx = crate::reverse::l7::L7EndpointCtx {
            src_ip,
            dst_ip,
            src_mac,
            dst_mac,
            is_l3_only: frame.is_l3_only,
            has_dst_mac: frame.has_dst_mac,
        };
        l4_payload = ip_body.to_vec();
        if l3.frag_offset.unwrap_or(0) > 0 {
            // Guard non-initial IPv4/IPv6 fragments so L4/L3 headers are never fabricated.
            match proto {
                6 => crate::reverse::l4::tcp::dissect_tcp(ip_body),
                132 => sd(Protocol::Sctp, String::from("sctp"), ip_body.to_vec()),
                33 => sd(Protocol::Dccp, String::from("dccp"), ip_body.to_vec()),
                136 => sd(Protocol::Udplite, String::from("udplite"), ip_body.to_vec()),
                _ => crate::reverse::l4::udp::dissect_udp(ip_body),
            }
        } else {
            match proto {
                6 => {
                    if let Some((src_port, dst_port)) = crate::reverse::l4::tcp::dissect_tcp_header(
                        ip_body,
                        src_ip,
                        dst_ip,
                        &mut l4,
                        &mut seq,
                        &mut ack_num,
                        &mut win,
                        &mut l4_payload,
                    ) {
                        if !l4_payload.is_empty() {
                            crate::reverse::l3::dissect_l3_over_l4(
                                TransportProto::Tcp,
                                src_port,
                                dst_port,
                                &l4_payload,
                                is_ipv6,
                                src_ip,
                            )
                            .or_else(|| {
                                crate::reverse::l7::dissect_l7(
                                    TransportProto::Tcp,
                                    src_port,
                                    dst_port,
                                    &l4_payload,
                                    is_ipv6,
                                    ep_ctx,
                                )
                            })
                            .unwrap_or_else(|| crate::reverse::l4::tcp::dissect_tcp(&l4_payload))
                        } else {
                            crate::reverse::l4::tcp::dissect_tcp(&l4_payload)
                        }
                    } else {
                        crate::reverse::l4::tcp::dissect_tcp(ip_body)
                    }
                }
                17 => {
                    if let Some((src_port, dst_port)) = crate::reverse::l4::udp::dissect_udp_header(
                        ip_body,
                        src_ip,
                        dst_ip,
                        &mut l4,
                        &mut l4_payload,
                    ) {
                        if dst_port == 0
                            && (l2.qinq.is_some()
                                || l2.mpls.is_some()
                                || !l2.mpls_stack.is_empty()
                                || l2.vlan.is_some())
                        {
                            build_standalone_l2(&l2, outer_pcp, outer_dei, l4_payload.clone())
                        } else if !l4_payload.is_empty() {
                            crate::reverse::l3::dissect_l3_over_l4(
                                TransportProto::Udp,
                                src_port,
                                dst_port,
                                &l4_payload,
                                is_ipv6,
                                src_ip,
                            )
                            .or_else(|| {
                                crate::reverse::l7::dissect_l7(
                                    TransportProto::Udp,
                                    src_port,
                                    dst_port,
                                    &l4_payload,
                                    is_ipv6,
                                    ep_ctx,
                                )
                            })
                            .unwrap_or_else(|| crate::reverse::l4::udp::dissect_udp(&l4_payload))
                        } else {
                            crate::reverse::l4::udp::dissect_udp(&l4_payload)
                        }
                    } else {
                        crate::reverse::l4::udp::dissect_udp(ip_body)
                    }
                }
                132 => crate::reverse::l4::dissect_sctp_packet(
                    ip_body,
                    is_ipv6,
                    ep_ctx,
                    &mut l4,
                    &mut seq,
                    &mut l4_payload,
                ),
                33 => crate::reverse::l4::dissect_dccp_packet(
                    ip_body,
                    is_ipv6,
                    ep_ctx,
                    &mut l4,
                    &mut seq,
                    &mut l4_payload,
                ),
                136 => crate::reverse::l4::dissect_udplite_packet(
                    ip_body,
                    is_ipv6,
                    ep_ctx,
                    &mut l4,
                    &mut l4_payload,
                ),
                _ => crate::reverse::l3::dissect_l3_ip_protocol(
                    proto, ip_body, is_ipv6, src_mac, src_ip, dst_ip,
                )
                .unwrap_or_else(|| sd(Protocol::Udp, String::from("udp"), ip_body.to_vec())),
            }
        }
    } else if cisco_pid == Some(0x2000) {
        cdp::dissect_cdp(&l2_payload)
    } else if cisco_pid == Some(0x0111)
        && let Some(dissection) = udld::dissect_udld(&l2_payload)
    {
        dissection
    } else if cisco_pid == Some(0x2003)
        && let Some(dissection) = vtp::dissect_vtp(&l2_payload, &mut src_ip)
    {
        dissection
    } else if cisco_pid == Some(0x2004)
        && let Some(dissection) = dtp::dissect_dtp(&l2_payload, src_mac)
    {
        dissection
    } else if is_isis {
        isis::dissect_isis(&l2_payload, src_mac)
    } else if ethertype == 0x88E5 {
        macsec::dissect_macsec(&l2_payload, src_mac)
    } else if ethertype == 0x8808 && l2_payload.len() >= 2 && l2_payload[0..2] == [0x01, 0x01] {
        pfc::dissect_pfc(&l2_payload)
    } else if matches!(ethertype, 0x8863 | 0x8864) {
        pppoe::dissect_pppoe(&l2_payload, ethertype)
    } else if ethertype == 0x894F
        && let Some(dissection) = nsh::dissect_nsh(&l2_payload)
    {
        dissection
    } else if ethertype == 0x8892
        && let Some(dissection) = profinet::dissect_profinet_l2(&l2_payload)
    {
        dissection
    } else if ethertype == 0x88B8
        && let Some(dissection) = goose::dissect_goose(&l2_payload)
    {
        dissection
    } else if ethertype == 0x88BA
        && let Some(dissection) = sv::dissect_sv(&l2_payload)
    {
        dissection
    } else if ethertype == 0x88A4
        && let Some(dissection) = ethercat::dissect_ethercat(&l2_payload, false)
    {
        dissection
    } else if ethertype == 0x8902
        && let Some(dissection) = cfm::dissect_cfm(&l2_payload)
    {
        dissection
    } else if ethertype == 0x892F
        && let Some(dissection) = hsr::dissect_hsr(&l2_payload)
    {
        dissection
    } else if ethertype == 0x88FB
        && let Some(dissection) = prp::dissect_prp(&l2_payload)
    {
        dissection
    } else if ethertype == 0x88E3
        && let Some(dissection) = mrp::dissect_mrp(&l2_payload)
    {
        dissection
    } else if ethertype == 0x88AB
        && let Some(dissection) = epl::dissect_epl(&l2_payload)
    {
        dissection
    } else if ethertype == 0x88CD
        && let Some(dissection) = sercosiii::dissect_sercosiii(&l2_payload)
    {
        dissection
    } else if ethertype == 0x88F7
        && let Some(dissection) = gptp::dissect_gptp(&l2_payload)
    {
        dissection
    } else if ethertype == 0xF1C1
        && let Some(dissection) = rtag::dissect_rtag(&l2_payload)
    {
        dissection
    } else if ethertype == 0x22F0
        && let Some(dissection) = avtp::dissect_avtp(&l2_payload)
    {
        dissection
    } else if ethertype == 0x8906
        && let Some(dissection) = fcoe::dissect_fcoe(&l2_payload)
    {
        dissection
    } else if ethertype == 0x8914
        && let Some(dissection) = fip::dissect_fip(&l2_payload, src_mac)
    {
        dissection
    } else if ethertype == 0x0806 && l2_payload.len() >= 28 {
        arp::dissect_arp(&l2_payload, src_mac, dst_mac, &mut src_ip, &mut dst_ip)
    } else if ethertype == 0x88CC {
        lldp::dissect_lldp(&l2_payload, src_mac)
    } else if ethertype <= 1500 && l2_payload.len() >= 7 && l2_payload[0..3] == [0x42, 0x42, 0x03] {
        stp::dissect_stp(&l2_payload[3..], src_mac)
    } else if ethertype == 0x8809
        && l2_payload.first() == Some(&0x03)
        && let Some(dissection) = efmoam::dissect_efmoam(&l2_payload)
    {
        dissection
    } else if ethertype == 0x8809 && l2_payload.len() >= 110 && l2_payload[0..2] == [0x01, 0x01] {
        lacp::dissect_lacp(&l2_payload, src_mac, dst_mac)
    } else if ethertype == 0x888E
        && l2_payload.len() >= 4
        && l2_payload[1] == 5
        && let Some(dissection) = mka::dissect_mka(&l2_payload)
    {
        dissection
    } else if ethertype == 0x888E && l2_payload.len() >= 4 {
        eapol::dissect_eapol(&l2_payload)
    } else {
        build_standalone_l2(&l2, outer_pcp, outer_dei, l2_payload.clone())
    };

    DissectedPacket {
        timestamp_ns: frame.timestamp_ns,
        raw_eth_frame: frame.eth_bytes,
        is_l3_only: frame.is_l3_only,
        has_dst_mac: frame.has_dst_mac,
        src_mac,
        dst_mac,
        l2,
        inner_ethertype,
        src_ip,
        dst_ip,
        has_ip_header,
        ip_proto,
        l3,
        l4,
        seq,
        ack_num,
        win,
        l4_payload,
        l2_payload,
        dissection,
    }
}

/// Formats a standalone `qinq`, `mpls`, or `vlan` [`ProtocolDissection`] from `l2`.
pub(crate) fn build_standalone_l2(
    l2: &L2Modifiers,
    outer_pcp: u8,
    outer_dei: u8,
    residual: Vec<u8>,
) -> ProtocolDissection {
    if let Some(qinq_spec) = &l2.qinq {
        return qinq::dissect_qinq(qinq_spec, outer_pcp, outer_dei, residual);
    }
    if !l2.mpls_stack.is_empty() {
        return mpls::dissect_mpls_stack(&l2.mpls_stack, residual);
    }
    if let Some(mpls_spec) = &l2.mpls {
        return mpls::dissect_mpls(mpls_spec, residual);
    }
    vlan::dissect_vlan(l2.vlan.as_ref(), residual)
}
