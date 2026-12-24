//! Cisco MetaData (TrustSec CMD / SGT) (`ciscometadata`) reverse decompiler.
//!
//! Standard: Cisco TrustSec SGT MetaData Header (0x8909).

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::c_be_u16;
use crate::reverse::{push_hex, push_if, push_ip_if};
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

/// Attempts to dissect a `ciscometadata` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ciscometadata(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 8 {
        return None;
    }
    let ver = *payload.first()?;
    let length = *payload.get(1)?;
    let opttype = c_be_u16(payload, 2)?;
    let sgt = c_be_u16(payload, 4)?;
    let inner_et = c_be_u16(payload, 6)?;
    let mut tokens = String::from("ciscometadata");
    push_if(&mut tokens, "version", ver, 1);
    push_if(&mut tokens, "length", length, 1);
    push_if(&mut tokens, "opttype", opttype, 1);
    push_if(&mut tokens, "sgt", sgt, 16);
    push_hex(
        &mut tokens,
        "innerethertype",
        u64::from(inner_et),
        0x0800,
        4,
    );
    let mut consumed = 8usize;
    if let Some(info) = parse_inner_ipv4(payload.get(8..)?) {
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
        consumed = 8 + info.total_len;
    }
    Some(ProtocolDissection {
        protocol: Protocol::Ciscometadata,
        tokens,
        residual_payload: payload.get(consumed..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
