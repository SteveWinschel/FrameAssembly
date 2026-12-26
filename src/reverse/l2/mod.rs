//! Layer 2 data-link framing and protocol PCAP-to-`.frasm` decompilers.
//!
//! This module implements the Stage 2 entry point ([`dissect_packet`]) and all 216 Layer 2 protocol
//! decompilers (including [`dispatch_ethertype`], [`dispatch_mpls_llc`], and [`dispatch_ppp_avtp`])
//! for FrameAssembly's PCAP and PCAPNG to `.frasm` reverse decompiler:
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

#[allow(
    unused_imports,
    reason = "shared reverse helper re-exports kept available for L2 dissector submodules"
)]
pub(crate) use crate::reverse::{
    be_u16, be_u32, be_u64, bytes_to_hex_lower, escape_frasm_string, format_mac_lower, ipv4_at,
    ipv6_at, le_u32, mac_at, push_hex, push_if, push_ip_if, push_mac_if, push_str_if, sd, sd_tp,
    src_v4_or,
};

/// Dissects a normalized Ethernet II / IEEE 802.3 frame across Layers 2, 3, 4, and 7.
pub(crate) fn dissect_packet(frame: NormalizedFrame) -> DissectedPacket {
    let bytes = frame.eth_bytes.as_slice();
    if frame.linktype == crate::pcap::LINKTYPE_LINUX_SLL2
        && bytes.len() >= 25
        && be_u16(bytes, 0) == 0x00FA
        && be_u16(bytes, 8) == 290
    {
        let mctp_payload = bytes.get(20..).unwrap_or(&[]);
        let mctp_owned = mctp_payload.to_vec();
        let dissection = mctpc::dissect_mctpc(mctp_payload)
            .or_else(|| pldm::dissect_pldm(mctp_payload))
            .or_else(|| nvmemi::dissect_nvmemi(mctp_payload))
            .or_else(|| spdm::dissect_spdm(mctp_payload))
            .or_else(|| mctp::dissect_mctp(mctp_payload))
            .unwrap_or_else(|| sd(Protocol::Mctp, String::from("mctp"), mctp_owned.clone()));
        return DissectedPacket {
            timestamp_ns: frame.timestamp_ns,
            raw_eth_frame: frame.eth_bytes,
            linktype: frame.linktype,
            is_l3_only: false,
            has_dst_mac: false,
            src_mac: [0x00, 0x00, 0x00, 0x00, 0x00, 0x01],
            dst_mac: [0x00, 0x00, 0x00, 0x00, 0x00, 0x02],
            l2: L2Modifiers::default(),
            inner_ethertype: 0x00FA,
            src_ip: None,
            dst_ip: None,
            has_ip_header: false,
            ip_proto: None,
            l3: L3Modifiers::default(),
            l4: L4Modifiers::default(),
            seq: None,
            ack_num: None,
            win: None,
            l4_payload: mctp_owned.clone(),
            l2_payload: mctp_owned,
            dissection,
            tx_offload_checksum: false,
        };
    }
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
    let pre_mpls_offset = offset;
    let had_mpls_et = matches!(ethertype, 0x8847 | 0x8848);
    mpls::peel_mpls(bytes, dst_mac, &mut ethertype, &mut offset, &mut l2);
    let mpls_raw = had_mpls_et.then(|| bytes.get(pre_mpls_offset..).unwrap_or(&[]));

    // 3. Handle IEEE 802.3 length framing and RFC 1042 802.2 LLC/SNAP headers.
    let mut l2_end = bytes.len();
    let mut cisco_pid: Option<u16> = None;
    let mut is_isis = false;
    let raw_len_field = (ethertype <= 1500).then_some(ethertype);
    let pre_llc_offset = offset;
    if ethertype <= 1500 {
        let end = offset
            .saturating_add(usize::from(ethertype))
            .min(bytes.len());
        l2_end = end;
        if end >= offset + 8
            && bytes.get(offset..offset + 6) == Some(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x0C])
        {
            cisco_pid = Some(be_u16(bytes, offset + 6));
            offset += 8;
        } else if end >= offset + 3 && bytes.get(offset..offset + 3) == Some(&[0xFE, 0xFE, 0x03]) {
            is_isis = true;
            offset += 3;
        } else if end >= offset + 8
            && bytes.get(offset..offset + 6) == Some(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00])
            && bytes.get(offset..).is_some_and(|s| {
                !s.starts_with(
                    crate::builders::l2::snap::DEFAULT_BODY
                        .get(..28)
                        .unwrap_or(&[]),
                )
            })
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
    let l2_slice = bytes.get(offset.min(l2_end)..l2_end).unwrap_or(&[]);
    let l2_payload = l2_slice.to_vec();
    let (mut src_ip, mut dst_ip, mut has_ip_header, mut ip_proto) = (None, None, false, None);
    let (mut l3, mut l4) = (L3Modifiers::default(), L4Modifiers::default());
    let (mut seq, mut ack_num, mut win) = (None, None, None);
    let mut l4_payload: Vec<u8> = l2_payload.clone();
    let mut l3_body: Option<&[u8]> = None;
    let mut tx_offload_checksum = false;

    // 4. Parse IPv4 (0x0800) or IPv6 (0x86DD) L3 header including options and extension chains.
    if ethertype == 0x0800
        && let Some(v4) = crate::reverse::l3::ip::extract_ipv4_l3(l2_slice, frame.is_truncated)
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
            ipid: (v4.ipid != 0).then_some(u32::from(v4.ipid)),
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
            sctp_ppid: None,
        };
        l4_payload = ip_body.to_vec();
        if l3.frag_offset.unwrap_or(0) > 0 {
            // Preserve true IP protocol / Next Header on non-initial fragments with zero fabricated L4 header.
            match proto {
                1 | 58 => sd(Protocol::Icmp, String::from("icmp"), ip_body.to_vec()),
                2 => sd(Protocol::Igmp, String::from("igmp"), ip_body.to_vec()),
                4 | 41 => sd(Protocol::Ipip, String::from("ipip"), ip_body.to_vec()),
                6 => crate::reverse::l4::tcp::dissect_tcp(ip_body),
                17 => crate::reverse::l4::udp::dissect_udp(ip_body),
                33 => sd(Protocol::Dccp, String::from("dccp"), ip_body.to_vec()),
                43 => sd(Protocol::Srv6, String::from("srv6"), ip_body.to_vec()),
                46 => sd(Protocol::Rsvp, String::from("rsvp"), ip_body.to_vec()),
                47 => sd(Protocol::Gre, String::from("gre"), ip_body.to_vec()),
                50 => sd(Protocol::Esp, String::from("esp"), ip_body.to_vec()),
                51 => sd(Protocol::Ah, String::from("ah"), ip_body.to_vec()),
                54 => sd(Protocol::Nhrp, String::from("nhrp"), ip_body.to_vec()),
                88 => sd(Protocol::Eigrp, String::from("eigrp"), ip_body.to_vec()),
                89 => sd(Protocol::Ospf, String::from("ospf"), ip_body.to_vec()),
                103 => sd(Protocol::Pim, String::from("pim"), ip_body.to_vec()),
                112 => sd(Protocol::Vrrp, String::from("vrrp"), ip_body.to_vec()),
                132 => sd(Protocol::Sctp, String::from("sctp"), ip_body.to_vec()),
                136 => sd(Protocol::Udplite, String::from("udplite"), ip_body.to_vec()),
                _ => crate::reverse::l3::rawip::dissect_rawip(proto, ip_body),
            }
        } else {
            match proto {
                6 => {
                    if let Some((src_port, dst_port, is_tx_offload)) =
                        crate::reverse::l4::tcp::dissect_tcp_header(
                            ip_body,
                            src_ip,
                            dst_ip,
                            frame.is_truncated,
                            &mut l4,
                            &mut seq,
                            &mut ack_num,
                            &mut win,
                            &mut l4_payload,
                        )
                    {
                        tx_offload_checksum |= is_tx_offload;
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
                    if let Some((src_port, dst_port, is_tx_offload)) =
                        crate::reverse::l4::udp::dissect_udp_header(
                            ip_body,
                            src_ip,
                            dst_ip,
                            frame.is_truncated,
                            &mut l4,
                            &mut l4_payload,
                        )
                    {
                        tx_offload_checksum |= is_tx_offload;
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
                .unwrap_or_else(|| crate::reverse::l3::rawip::dissect_rawip(proto, ip_body)),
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
    } else if let Some((dissection, matched_mpls_raw)) = dispatch_mpls_llc::dissect_mpls_and_llc(
        ethertype,
        &l2_payload,
        mpls_raw,
        raw_len_field.map(|_| &bytes[pre_llc_offset.min(l2_end)..l2_end]),
        raw_len_field.map(|_| &bytes[pre_llc_offset.min(bytes.len())..]),
    ) {
        if matched_mpls_raw {
            l2.mpls = None;
            l2.mpls_stack.clear();
        }
        dissection
    } else if let Some(dissection) =
        dispatch_ppp_avtp::dissect_ppp_avtp_and_ext(ethertype, &l2_payload)
    {
        dissection
    } else if let Some(dissection) = dispatch_ethertype::dissect_ethertype_protocols(
        ethertype,
        dst_mac,
        cisco_pid,
        &l2_payload,
        is_isis,
    ) {
        dissection
    } else if is_isis {
        isis::dissect_isis(&l2_payload, src_mac)
    } else if ethertype == 0x88E5 {
        macsec::dissect_macsec(&l2_payload, src_mac)
    } else if ethertype == 0x8808 && l2_payload.get(0..2) == Some(&[0x01, 0x01]) {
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
    } else if ethertype <= 1500
        && l2_payload.len() >= 7
        && l2_payload.get(0..3) == Some(&[0x42, 0x42, 0x03])
    {
        stp::dissect_stp(l2_payload.get(3..).unwrap_or(&[]), src_mac)
    } else if ethertype == 0x8809
        && l2_payload.first() == Some(&0x03)
        && let Some(dissection) = efmoam::dissect_efmoam(&l2_payload)
    {
        dissection
    } else if ethertype == 0x8809
        && l2_payload.len() >= 110
        && l2_payload.get(0..2) == Some(&[0x01, 0x01])
    {
        lacp::dissect_lacp(&l2_payload, src_mac, dst_mac)
    } else if ethertype == 0x888E
        && l2_payload.get(1) == Some(&5)
        && l2_payload.len() >= 4
        && let Some(dissection) = mka::dissect_mka(&l2_payload)
    {
        dissection
    } else if ethertype == 0x888E && l2_payload.len() >= 4 {
        eapol::dissect_eapol(&l2_payload)
    } else if l2.vlan.is_none()
        && l2.qinq.is_none()
        && l2.mpls.is_none()
        && l2.mpls_stack.is_empty()
    {
        if let Some(len_field) = raw_len_field
            && let Some(dissection) = snap::dissect_snap(&bytes[pre_llc_offset.min(l2_end)..l2_end])
                .or_else(|| llc::dissect_llc(len_field, &bytes[pre_llc_offset.min(l2_end)..l2_end]))
        {
            dissection
        } else if ethertype >= 0x0600 {
            eth::dissect_eth(ethertype, &l2_payload)
        } else {
            build_standalone_l2(&l2, outer_pcp, outer_dei, l2_payload.clone())
        }
    } else {
        build_standalone_l2(&l2, outer_pcp, outer_dei, l2_payload.clone())
    };

    DissectedPacket {
        timestamp_ns: frame.timestamp_ns,
        raw_eth_frame: frame.eth_bytes,
        linktype: frame.linktype,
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
        tx_offload_checksum,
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

// Extended v3.8.0 L2 dissectors
pub(crate) mod aarp;
pub(crate) mod aoe;
pub(crate) mod asamcmp;
pub(crate) mod batadv;
pub(crate) mod brcmtag;
pub(crate) mod brdwlk;
pub(crate) mod cesoeth;
pub(crate) mod cfp;
pub(crate) mod cgmp;
pub(crate) mod ciscometadata;
pub(crate) mod clnp;
pub(crate) mod ddp;
pub(crate) mod decdna;
pub(crate) mod declat;
pub(crate) mod decstp;
pub(crate) mod dispatch_ethertype;
pub(crate) mod dispatch_mpls_llc;
pub(crate) mod dispatch_ppp_avtp;
pub(crate) mod dlr;
pub(crate) mod ecp;
pub(crate) mod ecpri;
pub(crate) mod ectp;
pub(crate) mod edp;
pub(crate) mod elmi;
pub(crate) mod esis;
pub(crate) mod etag;
pub(crate) mod fdp;
pub(crate) mod gmrp;
pub(crate) mod gnw;
pub(crate) mod gvrp;
pub(crate) mod homeplug;
pub(crate) mod homeplugav;
pub(crate) mod hyperscsi;
pub(crate) mod ibmrpl;
pub(crate) mod ieee1905;
pub(crate) mod ieee802a;
pub(crate) mod ipx;
pub(crate) mod ismp;
pub(crate) mod lacpmarker;
pub(crate) mod llt;
pub(crate) mod lltd;
pub(crate) mod macc;
pub(crate) mod mdshdr;
pub(crate) mod mih;
pub(crate) mod mmrp;
pub(crate) mod mrpmsrp;
pub(crate) mod msnlb;
pub(crate) mod mvrp;
pub(crate) mod ncsi;
pub(crate) mod ossp;
pub(crate) mod pagp;
pub(crate) mod pbb;
pub(crate) mod rldp;
pub(crate) mod rohc;
pub(crate) mod rrcp;
pub(crate) mod rtmac;
pub(crate) mod sonmp;
pub(crate) mod tecmp;
pub(crate) mod trill;
pub(crate) mod tte;
pub(crate) mod vinesip;
pub(crate) mod vntag;
pub(crate) mod wol;
pub(crate) mod wsmp;
pub(crate) mod xnsidp;

// Extended 1,175-protocol reverse dissectors
pub(crate) mod acfcan;
pub(crate) mod acfcanbrief;
pub(crate) mod acfflexray;
pub(crate) mod acflin;
pub(crate) mod acfmost;
pub(crate) mod acfparallel;
pub(crate) mod acfsensor;
pub(crate) mod acfsensorbrief;
pub(crate) mod acfserial;
pub(crate) mod atcp;
pub(crate) mod avdeccacmp;
pub(crate) mod avdeccadp;
pub(crate) mod avdeccaecp;
pub(crate) mod avsp;
pub(crate) mod bacp;
pub(crate) mod bap;
pub(crate) mod bcpbpdu;
pub(crate) mod bcpncp;
pub(crate) mod bier;
pub(crate) mod bluecom;
pub(crate) mod bncp;
pub(crate) mod bofl;
pub(crate) mod bpq;
pub(crate) mod cbcp;
pub(crate) mod ccp;
pub(crate) mod cdpcp;
pub(crate) mod chap;
pub(crate) mod cl3;
pub(crate) mod crf;
pub(crate) mod csmencaps;
pub(crate) mod dectmitel;
pub(crate) mod dncp;
pub(crate) mod ecpppp;
pub(crate) mod eero;
pub(crate) mod eoe;
pub(crate) mod eth;
pub(crate) mod fgcphb;
pub(crate) mod fgcpsess;
pub(crate) mod foe;
pub(crate) mod hperm;
pub(crate) mod hpextllc;
pub(crate) mod intelans;
pub(crate) mod ipv6cp;
pub(crate) mod ipxcp;
pub(crate) mod ipxllc;
pub(crate) mod ipxspx;
pub(crate) mod l2isis;
pub(crate) mod lapbether;
pub(crate) mod lcp;
pub(crate) mod linx;
pub(crate) mod llap;
pub(crate) mod llc;
pub(crate) mod llcudp;
pub(crate) mod lqr;
pub(crate) mod mctp;
pub(crate) mod mctpc;
pub(crate) mod mopdl;
pub(crate) mod moprc;
pub(crate) mod mplscp;
pub(crate) mod mplsmac;
pub(crate) mod mplsmcc;
pub(crate) mod mplspmdlm;
pub(crate) mod mplspmdlmdm;
pub(crate) mod mplspmdm;
pub(crate) mod mplspmilm;
pub(crate) mod mplspmilmdm;
pub(crate) mod mplspsc;
pub(crate) mod mplstpfm;
pub(crate) mod mplstplock;
pub(crate) mod mplsy1711;
pub(crate) mod mpoa;
pub(crate) mod nbfcp;
pub(crate) mod netbiosllc;
pub(crate) mod nsrp;
pub(crate) mod ntscf;
pub(crate) mod nvmemi;
pub(crate) mod nwp;
pub(crate) mod oampdu;
pub(crate) mod oranfhcus;
pub(crate) mod osinlcp;
pub(crate) mod pap;
pub(crate) mod pldm;
pub(crate) mod pnmrrt;
pub(crate) mod pnptcp;
pub(crate) mod pppcomp;
pub(crate) mod pppeap;
pub(crate) mod pppeth;
pub(crate) mod pppipcp;
pub(crate) mod pppmp;
pub(crate) mod pppmux;
pub(crate) mod pppmuxcp;
pub(crate) mod pwcesopsn;
pub(crate) mod pwethcw;
pub(crate) mod pwethnocw;
pub(crate) mod pwoam;
pub(crate) mod pwsatopcw;
pub(crate) mod qnet;
pub(crate) mod rarp;
pub(crate) mod rawfr;
pub(crate) mod realtek;
pub(crate) mod realtekrep;
pub(crate) mod roce;
pub(crate) mod roofnet;
pub(crate) mod rplllc;
pub(crate) mod rtcfg;
pub(crate) mod siii;
pub(crate) mod slccp;
pub(crate) mod slmp;
pub(crate) mod snaeth;
pub(crate) mod snallc;
pub(crate) mod snap;
pub(crate) mod spap;
pub(crate) mod spdm;
pub(crate) mod tdmoe;
pub(crate) mod teb;
pub(crate) mod telkonet;
pub(crate) mod vinesecho;
pub(crate) mod vinesllc;
pub(crate) mod vjc;
pub(crate) mod vjuc;
pub(crate) mod vlacp;
pub(crate) mod vsncp;
pub(crate) mod vsnp;
pub(crate) mod wimaxm2m;
pub(crate) mod wpaneth;
pub(crate) mod x25llc;
pub(crate) mod xnsspp;
