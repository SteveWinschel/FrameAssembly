//! Layer 3 control, routing, overlay tunneling, redundancy, and security protocol PCAP-to-`.frasm` decompilers.
//!
//! This module implements the Layer 3 protocol decompilation stage for FrameAssembly's PCAP and
//! PCAPNG to `.frasm` decompiler across IPv4/IPv6 Layer 3 headers ([`ip`], [`ipv6`]), unified
//! `ICMPv6` dispatch ([`icmpv6`]), and all 39 supported Layer 3 network protocols (42 modules total):
//! - Direct IP-encapsulated protocols ([`dissect_l3_ip_protocol`]): `icmp` (`1` / `58`), `ndp`
//!   (`58`), `mld` (`58`), `igmp` (`2`), `ipip` (`4` / `41`), `srv6` (`43` type `4`), `rsvp` (`46`),
//!   `erspan` (`47` GRE `0x88BE` / `0x22EB`), `gre` (`47`), `esp` / `ipsec` (`50`), `ah` (`51`),
//!   `nhrp` (`54` / GRE `0x2001`), `eigrp` (`88`), `ospf` (`89`), `pim` (`103`), `vrrp` (`112`),
//!   and `l2tp` (`115`).
//! - Transport-encapsulated Layer 3 protocols ([`dissect_l3_over_l4`]): `bgp` (TCP `179`),
//!   `openflow` (TCP `6653` / `6633`), `bmp` (TCP `1790`), `rpkirtr` (TCP `323`), `pcep` (TCP
//!   `4189`), `ldp` (TCP/UDP `646`), `openvpn` (UDP/TCP `1194`), `vxlan` (UDP `4789`), `geneve`
//!   (UDP `6081`), `ikev2` (UDP `500` / `4500`), `wireguard` (UDP `51820`), `rip` (UDP `520` /
//!   `521`), `hsrp` (UDP `1985` / `2029`), `bfd` / `sbfd` (UDP `3784` / `4784` / `7784`), `l2tp`
//!   (UDP `1701`), `lisp` (UDP `4341` / `4342`), `glbp` (UDP `3222`), `gtpu` (UDP `2152`),
//!   `babel` (UDP `6696`), `capwap` (UDP `5246` / `5247`), `lspping` (UDP `3503`), `teredo` (UDP
//!   `3544`), plus L2-over-UDP tunnels (`profinet` `34964`, `ethercat` `34980`).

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
pub(crate) mod icmpv6;
pub(crate) mod igmp;
pub(crate) mod ikev2;
pub(crate) mod ip;
pub(crate) mod ipip;
pub(crate) mod ipsec;
pub(crate) mod ipv6;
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

use crate::ast::TransportProto;
use crate::reverse::ProtocolDissection;
use core::net::IpAddr;

/// Checks if an overlay tunnel inner frame matches FrameAssembly's 42-byte default inner frame.
pub(crate) fn is_default_overlay_inner(inner: &[u8]) -> bool {
    if inner == crate::builders::l3::gre::default_overlay_inner_ethernet().as_slice() {
        return true;
    }
    let l2_prefix = [0, 0, 0x5e, 0, 1, 1, 0, 0, 0x5e, 0, 1, 2];
    if inner.len() == 42
        && inner[0..12] == l2_prefix
        && inner[12..14] == [0x08, 0x00]
        && inner[20] == 0
        && inner[24..26] == [0, 0]
        && let Some(v4) = ip::extract_ipv4_l3(&inner[14..])
    {
        v4.is_zero_overlay_stub() && v4.payload == [0u8; 8]
    } else if inner.len() == 62
        && inner[0..12] == l2_prefix
        && inner[12..14] == [0x86, 0xdd]
        && let Some(v6) = ipv6::extract_ipv6_l3(&inner[14..])
    {
        v6.is_zero_overlay_stub() && v6.payload == [0u8; 8]
    } else {
        false
    }
}

/// Dispatches direct IP-encapsulated Layer 3 protocols by IPv4 protocol or IPv6 Next Header number.
pub(crate) fn dissect_l3_ip_protocol(
    ip_proto: u8,
    ip_body: &[u8],
    is_ipv6: bool,
    src_mac: [u8; 6],
    src_ip: Option<IpAddr>,
    dst_ip: Option<IpAddr>,
) -> Option<ProtocolDissection> {
    match ip_proto {
        1 => Some(icmp::dissect_icmp(ip_body, false, src_ip, dst_ip)),
        58 => Some(icmpv6::dissect_icmpv6(ip_body, src_mac, src_ip, dst_ip)),
        2 => Some(igmp::dissect_igmp(ip_body)),
        4 | 41 => Some(ipip::dissect_ipip(ip_body, ip_proto, is_ipv6)),
        43 => srv6::dissect_srv6(ip_body, src_ip, dst_ip),
        46 => Some(rsvp::dissect_rsvp(ip_body, src_ip, dst_ip)),
        47 => erspan::dissect_erspan(ip_body)
            .or_else(|| nhrp::dissect_nhrp_gre(ip_body, src_ip))
            .or_else(|| Some(gre::dissect_gre(ip_body))),
        50 => Some(ipsec::dissect_ipsec(ip_body)),
        51 => Some(ah::dissect_ah(ip_body)),
        54 => nhrp::dissect_nhrp_direct(ip_body, src_ip),
        88 => eigrp::dissect_eigrp(ip_body),
        89 => Some(ospf::dissect_ospf(ip_body, src_ip)),
        103 => Some(pim::dissect_pim(ip_body, src_ip, dst_ip)),
        112 => Some(vrrp::dissect_vrrp(ip_body, is_ipv6, src_ip)),
        115 => l2tp::dissect_l2tp(ip_body, true),
        _ => None,
    }
}

/// Dispatches Layer 3 routing, overlay tunnel, VPN, and SDN protocols encapsulated over TCP, UDP, or SCTP.
pub(crate) fn dissect_l3_over_l4(
    transport: TransportProto,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
    is_ipv6: bool,
    src_ip: Option<IpAddr>,
) -> Option<ProtocolDissection> {
    if payload.is_empty() {
        return None;
    }
    match transport {
        TransportProto::Tcp => {
            if (src_port == 179 || dst_port == 179)
                && let Some(dissection) = bgp::dissect_bgp(payload, src_ip)
            {
                return Some(dissection);
            }
            if (matches!(src_port, 6653 | 6633) || matches!(dst_port, 6653 | 6633))
                && let Some(dissection) = openflow::dissect_openflow(payload)
            {
                return Some(dissection);
            }
            if (src_port == 1790 || dst_port == 1790)
                && let Some(dissection) = bmp::dissect_bmp(payload, src_ip)
            {
                return Some(dissection);
            }
            if (src_port == 323 || dst_port == 323)
                && let Some(dissection) = rpkirtr::dissect_rpkirtr(payload)
            {
                return Some(dissection);
            }
            if (src_port == 646 || dst_port == 646)
                && let Some(dissection) =
                    ldp::dissect_ldp(TransportProto::Tcp, is_ipv6, payload, src_ip)
            {
                return Some(dissection);
            }
            if (src_port == 4189 || dst_port == 4189)
                && let Some(dissection) = pcep::dissect_pcep(payload)
            {
                return Some(dissection);
            }
            if (src_port == 1194 || dst_port == 1194)
                && let Some(dissection) = openvpn::dissect_openvpn(payload, true)
            {
                return Some(dissection);
            }
            None
        }
        TransportProto::Udp => {
            if (src_port == 4789 || dst_port == 4789)
                && let Some(dissection) = vxlan::dissect_vxlan(payload)
            {
                return Some(dissection);
            }
            if (src_port == 6081 || dst_port == 6081)
                && let Some(dissection) = geneve::dissect_geneve(payload)
            {
                return Some(dissection);
            }
            if (matches!(src_port, 500 | 4500) || matches!(dst_port, 500 | 4500))
                && let Some(dissection) = ikev2::dissect_ikev2(payload)
            {
                return Some(dissection);
            }
            if (src_port == 51820 || dst_port == 51820)
                && let Some(dissection) = wireguard::dissect_wireguard(payload)
            {
                return Some(dissection);
            }
            if (matches!(src_port, 520 | 521) || matches!(dst_port, 520 | 521))
                && let Some(dissection) = rip::dissect_rip(payload, is_ipv6)
            {
                return Some(dissection);
            }
            if (matches!(src_port, 1985 | 2029) || matches!(dst_port, 1985 | 2029))
                && let Some(dissection) = hsrp::dissect_hsrp(payload, src_ip)
            {
                return Some(dissection);
            }
            if (matches!(src_port, 3784 | 4784 | 6784 | 7784)
                || matches!(dst_port, 3784 | 4784 | 6784 | 7784))
                && let Some(dissection) =
                    bfd::dissect_bfd(payload, src_port == 7784 || dst_port == 7784)
            {
                return Some(dissection);
            }
            if (src_port == 6696 || dst_port == 6696)
                && let Some(dissection) = babel::dissect_babel(payload, is_ipv6)
            {
                return Some(dissection);
            }
            if (matches!(src_port, 5246 | 5247) || matches!(dst_port, 5246 | 5247))
                && let Some(dissection) =
                    capwap::dissect_capwap(payload, src_port == 5247 || dst_port == 5247)
            {
                return Some(dissection);
            }
            if (src_port == 1194 || dst_port == 1194)
                && let Some(dissection) = openvpn::dissect_openvpn(payload, false)
            {
                return Some(dissection);
            }
            if (src_port == 646 || dst_port == 646)
                && let Some(dissection) =
                    ldp::dissect_ldp(TransportProto::Udp, is_ipv6, payload, src_ip)
            {
                return Some(dissection);
            }
            if (src_port == 1701 || dst_port == 1701)
                && let Some(dissection) = l2tp::dissect_l2tp(payload, false)
            {
                return Some(dissection);
            }
            if (matches!(src_port, 4341 | 4342) || matches!(dst_port, 4341 | 4342))
                && let Some(dissection) = lisp::dissect_lisp(payload, src_port, dst_port, src_ip)
            {
                return Some(dissection);
            }
            if (src_port == 3222 || dst_port == 3222)
                && let Some(dissection) = glbp::dissect_glbp(payload, src_ip)
            {
                return Some(dissection);
            }
            if (src_port == 2152 || dst_port == 2152)
                && let Some(dissection) = gtpu::dissect_gtpu(payload, src_ip)
            {
                return Some(dissection);
            }
            if (src_port == 34964 || dst_port == 34964)
                && let Some(dissection) =
                    crate::reverse::l2::profinet::dissect_profinet_udp(payload)
            {
                return Some(dissection);
            }
            if (src_port == 34980 || dst_port == 34980)
                && let Some(dissection) =
                    crate::reverse::l2::ethercat::dissect_ethercat(payload, true)
            {
                return Some(dissection);
            }
            if (src_port == 3503 || dst_port == 3503)
                && let Some(dissection) = lspping::dissect_lspping(payload)
            {
                return Some(dissection);
            }
            if (src_port == 3544 || dst_port == 3544)
                && let Some(dissection) = teredo::dissect_teredo(payload)
            {
                return Some(dissection);
            }
            None
        }
        TransportProto::Sctp => {
            if (src_port == 646 || dst_port == 646)
                && let Some(dissection) =
                    ldp::dissect_ldp(TransportProto::Sctp, is_ipv6, payload, src_ip)
            {
                return Some(dissection);
            }
            None
        }
        TransportProto::Dccp | TransportProto::Udplite => None,
    }
}
