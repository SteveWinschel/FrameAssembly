//! MPLS-in-UDP Encapsulation (`mplsinudp`) reverse decompiler.
//!
//! Standard: RFC 7510.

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

/// Attempts to dissect a `mplsinudp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_mplsinudp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 4 {
        return None;
    }
    let w0 = c_be_u32(payload, 0)?;
    let label = (w0 >> 12) & 0x000F_FFFF;
    let tcval = ((w0 >> 9) & 0x07) as u8;
    let bos = (w0 & 0x100) != 0;
    let ttlval = (w0 & 0xFF) as u8;
    let mut pos = 4usize;
    let mut label2 = 0u32;
    if !bos
        && payload.len() >= 8
        && payload
            .get(4..)
            .is_none_or(|rest| parse_inner_ipv4(rest).is_none())
    {
        let w1 = c_be_u32(payload, 4)?;
        label2 = (w1 >> 12) & 0x000F_FFFF;
        pos = 8;
    }
    let mut tokens = String::from("mplsinudp");
    push_if(&mut tokens, "label", label, 100);
    push_if(&mut tokens, "label2", label2, 0);
    push_if(&mut tokens, "tcval", tcval, 0);
    push_if(&mut tokens, "ttlval", ttlval, 64);
    if label2 == 0 {
        push_bool_if(&mut tokens, "bosval", bos, true);
    }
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
        protocol: Protocol::Mplsinudp,
        tokens,
        residual_payload: payload.get(consumed..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
