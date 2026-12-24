//! B.A.T.M.A.N. Advanced Layer 2 Mesh (BATADV) (`batadv`) Layer 2 wire builder.
//!
//! Standard: Open-Mesh batman-adv Packet Format v15 (Linux kernel).

use crate::ast::BatadvSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;
use alloc::vec::Vec;

/// Builds a `batadv` Layer 2 Ethernet frame from `spec` and `payload_bytes`.
pub fn build_batadv_frame(
    ctx: &WireContext<'_>,
    spec: &BatadvSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let mut pkttype = spec.pkttype.unwrap_or(0);
    if spec.ogm == Some(true) {
        pkttype = 0;
    }
    if spec.bcast == Some(true) {
        pkttype = 1;
    }
    if spec.unicast == Some(true) {
        pkttype = 64;
    }
    let ver = spec.version.unwrap_or(15);
    let batttl = spec.batttl.unwrap_or(50);
    let flags = spec.flags.unwrap_or(0);
    let seqno = spec.seqno.unwrap_or(1);
    let orig = spec.orig.unwrap_or([0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB]);
    let prev = spec
        .prevsender
        .unwrap_or([0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB]);
    let res = spec.reserved.unwrap_or(0);
    let tq = spec.tq.unwrap_or(255);
    let tvlvlen = spec.tvlvlen.unwrap_or(0);
    let mut body = Vec::with_capacity(24 + usize::from(tvlvlen) + payload_bytes.len());
    body.push(pkttype);
    body.push(ver);
    body.push(batttl);
    body.push(flags);
    body.extend_from_slice(&seqno.to_be_bytes());
    body.extend_from_slice(&orig);
    body.extend_from_slice(&prev);
    body.push(res);
    body.push(tq);
    body.extend_from_slice(&tvlvlen.to_be_bytes());
    if tvlvlen > 0 {
        body.resize(24 + usize::from(tvlvlen), 0);
    }
    let dst_mac = ctx.dst_mac;
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        dst_mac,
        ctx.l2,
        0x4305,
        &body,
    ))
}
