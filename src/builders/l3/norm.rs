//! NACK-Oriented Reliable Multicast (NORM) (`norm`) Layer 3 wire payload builder.
//!
//! Standard: RFC 5740 (NACK-Oriented Reliable Multicast Protocol).

use alloc::vec::Vec;
use core::net::Ipv4Addr;

use crate::ast::NormSpec;
use crate::builders::WireContext;

/// Parses an IPv4 dotted string or integer into a 4-byte NORM Source ID.
fn parse_norm_sourceid(s: &str) -> [u8; 4] {
    if let Ok(ip) = s.parse::<Ipv4Addr>() {
        ip.octets()
    } else if let Ok(n) = s.parse::<u32>() {
        n.to_be_bytes()
    } else {
        [10, 0, 0, 1]
    }
}

/// Builds a `norm` wire payload from `spec` and `payload_bytes`.
pub fn build_norm_payload(
    _ctx: &WireContext<'_>,
    spec: &NormSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let version = spec.version.unwrap_or(1) & 0x0F;
    let msgtype = spec.msgtype.unwrap_or(1) & 0x0F;
    let hlen = spec.hlen.unwrap_or(4);
    let sequence = spec.sequence.unwrap_or(1);
    let sid = parse_norm_sourceid(spec.sourceid.unwrap_or("10.0.0.1"));
    let instanceid = spec.instanceid.unwrap_or(0);
    let grtt = spec.grtt.unwrap_or(0);
    let backoff = spec.backoff.unwrap_or(0);
    let gsize = spec.gsize.unwrap_or(0);
    let flags = spec.flags.unwrap_or(0);
    let objtid = spec.objtid.unwrap_or(0);
    let mut body = Vec::with_capacity(18 + payload_bytes.len());
    body.push((version << 4) | msgtype);
    body.push(hlen);
    body.extend_from_slice(&sequence.to_be_bytes());
    body.extend_from_slice(&sid);
    body.extend_from_slice(&instanceid.to_be_bytes());
    body.push(grtt);
    body.push(backoff);
    body.push(gsize);
    body.push(flags);
    body.extend_from_slice(&objtid.to_be_bytes());
    body.extend_from_slice(&[0u8; 2]);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
