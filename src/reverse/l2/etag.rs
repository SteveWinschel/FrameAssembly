//! IEEE 802.1BR Bridge Port Extension (E-TAG) (`etag`) reverse decompiler.
//!
//! Standard: IEEE 802.1BR-2012 / IEEE 802.1Q.

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::{c_be_u16, push_bool_if};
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

/// Attempts to dissect a `etag` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_etag(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 6 {
        return None;
    }
    let w0 = c_be_u16(payload, 0)?;
    let w1 = c_be_u16(payload, 2)?;
    let epcp = ((w0 >> 13) & 0x07) as u8;
    let edei = ((w0 >> 12) & 0x01) != 0;
    let ing_base = w0 & 0x0FFF;
    let res = ((w1 >> 14) & 0x03) as u8;
    let grp = ((w1 >> 12) & 0x03) as u8;
    let ecid_base = w1 & 0x0FFF;
    let (ing_ext, ecid_ext, pos) = if payload.len() >= 8 + 20
        && c_be_u16(payload, 4) != Some(0x0800)
        && payload.get(8).map(|b| b >> 4) == Some(4)
    {
        (*payload.get(4)?, *payload.get(5)?, 6usize)
    } else {
        (0u8, 0u8, 4usize)
    };
    let inner_et = c_be_u16(payload, pos)?;
    let inner_off = pos + 2;
    let mut tokens = String::from("etag");
    push_if(&mut tokens, "epcp", epcp, 0);
    push_bool_if(&mut tokens, "edei", edei, false);
    push_if(&mut tokens, "ingressecidbase", ing_base, 10);
    push_if(&mut tokens, "reserved", res, 0);
    push_if(&mut tokens, "grp", grp, 0);
    push_if(&mut tokens, "ecidbase", ecid_base, 20);
    push_if(&mut tokens, "ingressecidext", ing_ext, 0);
    push_if(&mut tokens, "ecidext", ecid_ext, 0);
    push_hex(
        &mut tokens,
        "innerethertype",
        u64::from(inner_et),
        0x0800,
        4,
    );
    let mut consumed = inner_off;
    if let Some(info) = parse_inner_ipv4(payload.get(inner_off..)?) {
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
        consumed = inner_off + info.total_len;
    }
    Some(ProtocolDissection {
        protocol: Protocol::Etag,
        tokens,
        residual_payload: payload.get(consumed..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
