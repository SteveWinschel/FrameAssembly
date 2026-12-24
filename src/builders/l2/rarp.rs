//! Reverse Address Resolution Protocol (RARP) (`rarp`) Layer 2 wire builder.
//!
//! Standard: RFC 903 (EtherType 0x8035).

use alloc::vec::Vec;
use core::net::IpAddr;

use crate::ast::RarpSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;

/// Default zero-modifier `rarp` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x01, 0x08, 0x00, 0x06, 0x04, 0x00, 0x03, 0x00, 0x00, 0x5E, 0x00, 0x01, 0x02, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x5E, 0x00, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `rarp` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_rarp_frame(
    ctx: &WireContext<'_>,
    spec: &RarpSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let htype = spec.htype.unwrap_or(1);
    let ptype = spec.ptype.unwrap_or(0x0800);
    let hlen = spec.hlen.unwrap_or(6);
    let plen = spec.plen.unwrap_or(4);
    let opcode = spec.opcode.unwrap_or(3);
    let smac = spec
        .sendermac
        .unwrap_or([0x00, 0x00, 0x5E, 0x00, 0x01, 0x02]);
    let tmac = spec
        .targetmac
        .unwrap_or([0x00, 0x00, 0x5E, 0x00, 0x01, 0x02]);
    let sip = match spec.senderip {
        Some(IpAddr::V4(v4)) => v4.octets(),
        _ => [0, 0, 0, 0],
    };
    let tip = match spec.targetip {
        Some(IpAddr::V4(v4)) => v4.octets(),
        _ => [0, 0, 0, 0],
    };
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    body.extend_from_slice(&htype.to_be_bytes());
    body.extend_from_slice(&ptype.to_be_bytes());
    body.push(hlen);
    body.push(plen);
    body.extend_from_slice(&opcode.to_be_bytes());
    body.extend_from_slice(&smac);
    body.extend_from_slice(&sip);
    body.extend_from_slice(&tmac);
    body.extend_from_slice(&tip);
    body.resize(DEFAULT_BODY.len(), 0);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        ctx.dst_mac,
        ctx.l2,
        0x8035,
        &body,
    ))
}
