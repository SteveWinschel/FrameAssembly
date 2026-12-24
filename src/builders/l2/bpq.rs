//! Amateur Radio BPQ AX.25 over Ethernet (0x08FF) (`bpq`) Layer 2 wire builder.
//!
//! Standard: G8BPQ Ethernet AX.25 (EtherType 0x08FF).

use alloc::vec::Vec;

use crate::ast::BpqSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;

/// Encodes a 6-byte AX.25 shifted callsign (padded with ASCII space `0x20 << 1`).
fn encode_call(call: &str) -> [u8; 6] {
    let mut out = [0x40u8; 6];
    for (dst, b) in out.iter_mut().zip(call.bytes()) {
        *dst = b << 1;
    }
    out
}

/// Default zero-modifier `bpq` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x10, 0x00, 0x82, 0xA0, 0xA4, 0xA6, 0x40, 0x40, 0x60, 0x9C, 0x60, 0x86, 0x82, 0x98, 0x98, 0x61,
    0x03, 0xF0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `bpq` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_bpq_frame(
    ctx: &WireContext<'_>,
    spec: &BpqSpec<'_>,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let bpqlen = spec.bpqlen.unwrap_or(16);
    let dst = encode_call(spec.dstcall.unwrap_or("APRS"));
    let src = encode_call(spec.srccall.unwrap_or("N0CALL"));
    let ctrl = spec.ctrl.unwrap_or(0x03);
    let axpid = spec.axpid.unwrap_or(0xF0);
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    body.extend_from_slice(&bpqlen.to_le_bytes());
    body.extend_from_slice(&dst);
    body.push(0x60);
    body.extend_from_slice(&src);
    body.push(0x61);
    body.push(ctrl);
    body.push(axpid);
    body.resize(DEFAULT_BODY.len(), 0);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        ctx.dst_mac,
        ctx.l2,
        0x08FF,
        &body,
    ))
}
