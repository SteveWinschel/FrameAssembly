//! ISO 8473 Connectionless Network Protocol (CLNP) (`clnp`) Layer 2 wire builder.
//!
//! Standard: ISO/IEC 8473-1 / X.233 / RFC 1070.

use crate::ast::ClnpSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;
use alloc::vec::Vec;

/// Builds a `clnp` Layer 2 Ethernet frame from `spec` and `payload_bytes`.
pub fn build_clnp_frame(
    ctx: &WireContext<'_>,
    spec: &ClnpSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let nlpid = spec.nlpid.unwrap_or(0x81);
    let ver = spec.version.unwrap_or(1);
    let lifetime = spec.lifetime.unwrap_or(64);
    let sp = spec.sp.unwrap_or(false);
    let moreseg = spec.moreseg.unwrap_or(false);
    let er = spec.er.unwrap_or(false);
    let pdutype = spec.pdutype.unwrap_or(0x1C) & 0x1F;
    let flags = (u8::from(sp) << 7) | (u8::from(moreseg) << 6) | (u8::from(er) << 5) | pdutype;
    let dstnsap = spec
        .dstnsap
        .as_deref()
        .unwrap_or(&[0x49, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x01]);
    let srcnsap = spec
        .srcnsap
        .as_deref()
        .unwrap_or(&[0x49, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x02]);
    let mut pdu = Vec::with_capacity(48);
    pdu.push(nlpid);
    pdu.push(0);
    pdu.push(ver);
    pdu.push(lifetime);
    pdu.push(flags);
    pdu.extend_from_slice(&[0, 0]);
    pdu.extend_from_slice(&spec.checksum.unwrap_or(0).to_be_bytes());
    pdu.push(dstnsap.len() as u8);
    pdu.extend_from_slice(dstnsap);
    pdu.push(srcnsap.len() as u8);
    pdu.extend_from_slice(srcnsap);
    if sp {
        pdu.extend_from_slice(&spec.duid.unwrap_or(0).to_be_bytes());
        pdu.extend_from_slice(&spec.segoff.unwrap_or(0).to_be_bytes());
        pdu.extend_from_slice(&spec.totallen.unwrap_or(pdu.len() as u16 + 6).to_be_bytes());
    }
    let hdrlen = spec.hdrlen.unwrap_or(pdu.len() as u8);
    let seglen = spec.seglen.unwrap_or(pdu.len() as u16);
    pdu[1] = hdrlen;
    pdu[5..7].copy_from_slice(&seglen.to_be_bytes());
    let mut body = Vec::with_capacity(3 + pdu.len() + payload_bytes.len());
    body.extend_from_slice(&[0xFE, 0xFE, 0x03]);
    body.extend_from_slice(&pdu);
    let dst_mac = ctx.dst_mac;
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        dst_mac,
        ctx.l2,
        body.len() as u16,
        &body,
    ))
}
