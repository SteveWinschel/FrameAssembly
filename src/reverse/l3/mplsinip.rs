//! MPLS-in-IP Encapsulation (`mplsinip`) reverse decompiler.
//!
//! Standard: RFC 4023.

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::{c_be_u32, push_bool_if};
use crate::reverse::{push_if, push_ip_if};
use alloc::string::String;
use core::net::Ipv4Addr;

/// Parsed fields extracted from an encapsulated inner IPv4 header and L4 prefix.
struct InnerIpv4Info {
    /// IPv4 protocol number.
    proto: u8,
    /// Source IPv4 address.
    src_ip: core::net::Ipv4Addr,
    /// Destination IPv4 address.
    dst_ip: core::net::Ipv4Addr,
    /// L4 source port.
    sport: u16,
    /// L4 destination port.
    dport: u16,
    /// Consumed byte length of the inner IPv4 packet.
    total_len: usize,
}

/// Safely parses an inner IPv4 packet starting at `b`.
fn parse_inner_ipv4(b: &[u8]) -> Option<InnerIpv4Info> {
    let ver_ihl = *b.first()?;
    if (ver_ihl >> 4) != 4 {
        return None;
    }
    let ihl = usize::from(ver_ihl & 0x0F).checked_mul(4)?;
    if ihl < 20 || b.len() < ihl {
        return None;
    }
    let total_len = usize::from(crate::reverse::carriers::c_be_u16(b, 2)?);
    if total_len < ihl || b.len() < total_len {
        return None;
    }
    let proto = *b.get(9)?;
    let src_bytes = b.get(12..16)?;
    let dst_bytes = b.get(16..20)?;
    let src_ip = core::net::Ipv4Addr::new(src_bytes[0], src_bytes[1], src_bytes[2], src_bytes[3]);
    let dst_ip = core::net::Ipv4Addr::new(dst_bytes[0], dst_bytes[1], dst_bytes[2], dst_bytes[3]);
    let sport = crate::reverse::carriers::c_be_u16(b, ihl).unwrap_or(0);
    let dport = crate::reverse::carriers::c_be_u16(b, ihl + 2).unwrap_or(0);
    Some(InnerIpv4Info {
        proto,
        src_ip,
        dst_ip,
        sport,
        dport,
        total_len,
    })
}

/// Attempts to dissect a `mplsinip` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_mplsinip(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 4 {
        return None;
    }
    let mut pos = 0usize;
    let mut labels = alloc::vec::Vec::new();
    let mut first_tc = 0u8;
    let mut first_ttl = 64u8;
    let mut first_bos = true;
    for _ in 0..4 {
        if pos > 0
            && payload
                .get(pos..)
                .is_some_and(|rest| parse_inner_ipv4(rest).is_some())
        {
            break;
        }
        let w = c_be_u32(payload, pos)?;
        let lbl = (w >> 12) & 0x000F_FFFF;
        let tc = ((w >> 9) & 0x07) as u8;
        let s = (w & 0x100) != 0;
        let ttl = (w & 0xFF) as u8;
        if pos == 0 {
            first_tc = tc;
            first_ttl = ttl;
            first_bos = s;
        }
        labels.push(lbl);
        pos += 4;
        if s {
            break;
        }
    }
    let mut tokens = String::from("mplsinip");
    let top_label = labels.first().copied().unwrap_or(100);
    push_if(&mut tokens, "label", top_label, 100);
    push_if(&mut tokens, "tcval", first_tc, 0);
    push_if(&mut tokens, "ttlval", first_ttl, 64);
    let mut entropy = false;
    let mut label2 = 0u32;
    if labels.len() >= 2 {
        if labels.get(1) == Some(&7) && labels.len() >= 3 {
            entropy = true;
        } else {
            label2 = labels.get(1).copied().unwrap_or(0);
            if labels.len() >= 4 && labels.get(2) == Some(&7) {
                entropy = true;
            }
        }
    } else {
        push_bool_if(&mut tokens, "bosval", first_bos, true);
    }
    push_if(&mut tokens, "label2", label2, 0);
    push_bool_if(&mut tokens, "entropy", entropy, false);
    let mut consumed = pos;
    if let Some(info) = parse_inner_ipv4(payload.get(pos..)?) {
        push_ip_if(
            &mut tokens,
            "innersrcip",
            info.src_ip,
            Ipv4Addr::new(10, 0, 0, 1),
        );
        push_ip_if(
            &mut tokens,
            "innerdstip",
            info.dst_ip,
            Ipv4Addr::new(10, 0, 0, 2),
        );
        push_if(&mut tokens, "innerproto", info.proto, 17);
        push_if(&mut tokens, "innersport", info.sport, 1234);
        push_if(&mut tokens, "innerdport", info.dport, 5678);
        consumed = pos + info.total_len;
    }
    Some(ProtocolDissection {
        protocol: Protocol::Mplsinip,
        tokens,
        residual_payload: payload.get(consumed..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
