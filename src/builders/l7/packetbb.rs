//! RFC 5444 PacketBB (MANET Generalized Packet/Message Format) (`packetbb`) wire payload builder.
//!
//! Standard: RFC 5444 (UDP `269`).

use crate::ast::PacketbbSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;
use core::net::Ipv4Addr;

/// Parses a PacketBB message type keyword or numeric byte.
fn parse_msgtype(val: &str) -> u8 {
    match val {
        "hello" => 0,
        "tc" => 1,
        other => other.parse::<u8>().unwrap_or(1),
    }
}

/// Builds a `packetbb` wire payload from `spec` and `payload_bytes`.
pub fn build_packetbb_payload(
    _ctx: &WireContext<'_>,
    spec: &PacketbbSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let version = spec.version.unwrap_or(0) & 0x0F;
    let hasseq = spec.hasseq.unwrap_or(false);
    let mut pktflags = spec.pktflags.unwrap_or(0) & 0x0F;
    if hasseq {
        pktflags |= 0x08;
    }
    let hasorigin = spec.hasorigin.unwrap_or(false);
    let mut msgflags = spec.msgflags.unwrap_or(0);
    if hasorigin {
        msgflags |= 0x80;
    }
    let addrlen = if hasorigin {
        spec.addrlen.unwrap_or(3) & 0x0F
    } else {
        spec.addrlen.unwrap_or(0) & 0x0F
    };
    let origin_bytes = if hasorigin {
        spec.originip
            .and_then(|s| s.parse::<Ipv4Addr>().ok())
            .unwrap_or(Ipv4Addr::new(10, 0, 0, 1))
            .octets()
            .to_vec()
    } else {
        Vec::new()
    };
    let tlvlen = spec.tlvlen.unwrap_or(0);
    let msg_size = 6usize
        .saturating_add(origin_bytes.len())
        .saturating_add(usize::from(tlvlen))
        .min(usize::from(u16::MAX)) as u16;

    let mut out =
        Vec::with_capacity(16 + origin_bytes.len() + usize::from(tlvlen) + payload_bytes.len());
    out.push((version << 4) | pktflags);
    if hasseq {
        out.extend_from_slice(&spec.pktseq.unwrap_or(1).to_be_bytes());
    }
    out.push(spec.msgtype.map_or(1, parse_msgtype));
    out.push((msgflags & 0xF0) | addrlen);
    out.extend_from_slice(&msg_size.to_be_bytes());
    out.extend_from_slice(&origin_bytes);
    out.extend_from_slice(&tlvlen.to_be_bytes());
    out.resize(out.len().saturating_add(usize::from(tlvlen)), 0);
    out.extend_from_slice(payload_bytes);
    out
}
