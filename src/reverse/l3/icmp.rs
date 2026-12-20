//! Internet Control Message Protocol (ICMPv4 RFC 792 & ICMPv6 RFC 4443) Layer 3 PCAP-to-`.frasm` decompiler.
//!
//! This module implements the fuzz-safe PCAP and PCAPNG decompiler for IPv4 `icmp` (IP protocol
//! `1`) and IPv6 `ICMPv6` (Next Header `58`) diagnostic and control messages. It maps message
//! types to canonical keywords (`echorequest`, `echoreply`, `destunreach`, `timeexceeded`,
//! `redirect`, or numeric `type`), extracts `code`, Echo `id` and `seq`, or IPv4 Redirect
//! `gateway`, and elides default FrameAssembly echo payload bytes when unchanged.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::net::{IpAddr, Ipv4Addr};

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, be_u16, ipv4_at, push_hex, push_if, sd};

/// Decompiles an RFC 792 / RFC 4443 `icmp` or `ICMPv6` message into a [`ProtocolDissection`].
pub(crate) fn dissect_icmp(
    bytes: &[u8],
    is_ipv6: bool,
    src_ip: Option<IpAddr>,
    dst_ip: Option<IpAddr>,
) -> ProtocolDissection {
    if bytes.len() < 4 {
        return sd(Protocol::Icmp, String::from("icmp"), bytes.to_vec());
    }
    let icmp_type = bytes[0];
    let icmp_code = bytes[1];
    let mut tokens = String::from("icmp");
    let (kw, is_echo, is_v4_redirect) = match (is_ipv6, icmp_type) {
        (false, 8) | (true, 128) => (Some(" echorequest"), true, false),
        (false, 0) | (true, 129) => (Some(" echoreply"), true, false),
        (false, 3) | (true, 1) => (Some(" destunreach"), false, false),
        (false, 11) | (true, 3) => (Some(" timeexceeded"), false, false),
        (false, 5) => (Some(" redirect"), false, true),
        (true, 137) => (Some(" redirect"), false, false),
        _ => (None, false, false),
    };
    if let Some(keyword) = kw {
        tokens.push_str(keyword);
    } else {
        let _ = write!(tokens, " type {icmp_type}");
    }
    push_if(&mut tokens, "code", icmp_code, 0);
    let is_default_err_stub = |tail: &[u8]| -> bool {
        match (is_ipv6, src_ip, dst_ip) {
            (false, Some(IpAddr::V4(src_v4)), Some(IpAddr::V4(dst_v4))) => {
                let stub = crate::builders::l3::icmp::default_icmpv4_invoking_stub(
                    src_v4.octets(),
                    dst_v4.octets(),
                );
                tail == stub
            }
            (true, Some(IpAddr::V6(src_v6)), Some(IpAddr::V6(dst_v6))) => {
                let stub = crate::builders::l3::icmp::default_icmpv6_invoking_stub(
                    src_v6.octets(),
                    dst_v6.octets(),
                );
                tail == stub
            }
            _ => false,
        }
    };
    let residual = if is_echo && bytes.len() >= 8 {
        push_hex(&mut tokens, "id", u64::from(be_u16(bytes, 4)), 0x1234, 4);
        push_if(&mut tokens, "seq", be_u16(bytes, 6), 1);
        if &bytes[8..] == b"FrameAssembly ICMP Echo" {
            Vec::new()
        } else {
            bytes[8..].to_vec()
        }
    } else if is_v4_redirect && bytes.len() >= 8 {
        push_if(
            &mut tokens,
            "gateway",
            ipv4_at(bytes, 4),
            Ipv4Addr::UNSPECIFIED,
        );
        if is_default_err_stub(&bytes[8..]) {
            Vec::new()
        } else {
            bytes[8..].to_vec()
        }
    } else if is_ipv6 && icmp_type == 137 && bytes.len() >= 40 {
        bytes[40..].to_vec()
    } else if bytes.len() >= 8 {
        if is_default_err_stub(&bytes[8..]) {
            Vec::new()
        } else {
            bytes[8..].to_vec()
        }
    } else {
        bytes[4..].to_vec()
    };
    sd(Protocol::Icmp, tokens, residual)
}

/// Decompiles an RFC 4443 `ICMPv6` diagnostic or control message (`ip_proto == 58`) into a [`ProtocolDissection`].
pub(crate) fn dissect_icmpv6(
    bytes: &[u8],
    src_ip: Option<IpAddr>,
    dst_ip: Option<IpAddr>,
) -> ProtocolDissection {
    dissect_icmp(bytes, true, src_ip, dst_ip)
}
