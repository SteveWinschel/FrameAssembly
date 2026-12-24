//! RObust Header Compression (ROHC over Ethernet) (`rohc`) reverse decompiler.
//!
//! Standard: RFC 3095 / RFC 5225 / IEEE EtherType 0x22F1.

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::push_bool_if;
use crate::reverse::{push_hex, push_if, push_ip_if};
use alloc::string::String;
use core::net::Ipv4Addr;

/// Parsed fields extracted from an encapsulated inner IPv4 header and L4 prefix.
struct InnerIpv4Info {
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
    let src_bytes = b.get(12..16)?;
    let dst_bytes = b.get(16..20)?;
    let src_ip = core::net::Ipv4Addr::new(src_bytes[0], src_bytes[1], src_bytes[2], src_bytes[3]);
    let dst_ip = core::net::Ipv4Addr::new(dst_bytes[0], dst_bytes[1], dst_bytes[2], dst_bytes[3]);
    let sport = crate::reverse::carriers::c_be_u16(b, ihl).unwrap_or(0);
    let dport = crate::reverse::carriers::c_be_u16(b, ihl + 2).unwrap_or(0);
    Some(InnerIpv4Info {
        src_ip,
        dst_ip,
        sport,
        dport,
        total_len,
    })
}

/// Attempts to dissect a `rohc` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_rohc(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 2 {
        return None;
    }
    let mut pos = 0usize;
    let mut cid = 0u16;
    let mut addcid = false;
    let mut largecid = false;
    let first = *payload.first()?;
    if (0xE0..=0xEF).contains(&first) {
        cid = u16::from(first & 0x0F);
        addcid = true;
        pos = 1;
    }
    let pkttype = *payload.get(pos)?;
    pos += 1;
    if let Some(&c0) = payload.get(pos)
        && (c0 & 0xC0) == 0x80
        && payload.len() >= pos + 3
    {
        let c1 = *payload.get(pos + 1)?;
        cid = (u16::from(c0 & 0x3F) << 8) | u16::from(c1);
        largecid = true;
        pos += 2;
    }
    let profile = *payload.get(pos)?;
    pos += 1;
    let mut crc = 0u8;
    if payload.get(pos).map(|b| b >> 4) != Some(4)
        && payload.get(pos + 1).map(|b| b >> 4) == Some(4)
    {
        crc = *payload.get(pos)?;
        pos += 1;
    }
    let mut tokens = String::from("rohc");
    push_hex(&mut tokens, "pkttype", u64::from(pkttype), 0xFD, 2);
    push_if(&mut tokens, "profile", profile, 0);
    push_if(&mut tokens, "cid", cid, 0);
    push_bool_if(&mut tokens, "largecid", largecid, false);
    push_bool_if(&mut tokens, "addcid", addcid, false);
    push_if(&mut tokens, "crc", crc, 0);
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
        push_if(&mut tokens, "innersport", info.sport, 1234);
        push_if(&mut tokens, "innerdport", info.dport, 5678);
        consumed = pos + info.total_len;
    }
    Some(ProtocolDissection {
        protocol: Protocol::Rohc,
        tokens,
        residual_payload: payload.get(consumed..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
