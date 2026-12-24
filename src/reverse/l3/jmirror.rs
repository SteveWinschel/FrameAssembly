//! Juniper Packet Mirror (JMIRROR) (`jmirror`) reverse decompiler.
//!
//! Standard: Juniper JUNOS Dynamic Flow Capture / JMIRROR (UDP 30030).

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bool_if};
use crate::reverse::{push_if, push_ip_if};
use alloc::string::String;
use core::net::Ipv4Addr;

/// Parsed fields extracted from an encapsulated inner IPv4 header and L4 prefix.
struct InnerIpv4Info {
    /// IPv4 DSCP field.
    dscp: u8,
    /// IPv4 TTL field.
    ttl: u8,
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
    let dscp = b.get(1)? >> 2;
    let total_len = usize::from(crate::reverse::carriers::c_be_u16(b, 2)?);
    if total_len < ihl || b.len() < total_len {
        return None;
    }
    let ttl = *b.get(8)?;
    let proto = *b.get(9)?;
    let src_bytes = b.get(12..16)?;
    let dst_bytes = b.get(16..20)?;
    let src_ip = core::net::Ipv4Addr::new(src_bytes[0], src_bytes[1], src_bytes[2], src_bytes[3]);
    let dst_ip = core::net::Ipv4Addr::new(dst_bytes[0], dst_bytes[1], dst_bytes[2], dst_bytes[3]);
    let sport = crate::reverse::carriers::c_be_u16(b, ihl).unwrap_or(0);
    let dport = crate::reverse::carriers::c_be_u16(b, ihl + 2).unwrap_or(0);
    Some(InnerIpv4Info {
        dscp,
        ttl,
        proto,
        src_ip,
        dst_ip,
        sport,
        dport,
        total_len,
    })
}

/// Attempts to dissect a `jmirror` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_jmirror(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 16 {
        return None;
    }
    let iid = c_be_u32(payload, 0)?;
    let sid = c_be_u32(payload, 4)?;
    let mut tokens = String::from("jmirror");
    push_if(&mut tokens, "interceptid", iid, 1);
    push_if(&mut tokens, "sessionid", sid, 1);
    let inner = payload.get(8..)?;
    let mut consumed = 8usize;
    if inner.first().map(|b| b >> 4) == Some(6) && inner.len() >= 44 {
        let tc = ((inner.first()? & 0x0F) << 4) | (inner.get(1)? >> 4);
        let dscp = tc >> 2;
        let plen = usize::from(c_be_u16(inner, 4)?);
        let proto = *inner.get(6)?;
        let ttl = *inner.get(7)?;
        let sport = c_be_u16(inner, 40).unwrap_or(1234);
        let dport = c_be_u16(inner, 42).unwrap_or(5678);
        push_bool_if(&mut tokens, "innerip6", true, false);
        push_if(&mut tokens, "innerdscp", dscp, 0);
        push_if(&mut tokens, "innerttl", ttl, 64);
        push_if(&mut tokens, "innerproto", proto, 17);
        push_if(&mut tokens, "innersport", sport, 1234);
        push_if(&mut tokens, "innerdport", dport, 5678);
        consumed = (8 + 40 + plen).min(payload.len());
    } else if let Some(info) = parse_inner_ipv4(inner) {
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
        push_if(&mut tokens, "innerdscp", info.dscp, 0);
        push_if(&mut tokens, "innerttl", info.ttl, 64);
        push_if(&mut tokens, "innerproto", info.proto, 17);
        push_if(&mut tokens, "innersport", info.sport, 1234);
        push_if(&mut tokens, "innerdport", info.dport, 5678);
        consumed = 8 + info.total_len;
    }
    Some(ProtocolDissection {
        protocol: Protocol::Jmirror,
        tokens,
        residual_payload: payload.get(consumed..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
