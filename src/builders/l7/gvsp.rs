//! GigE Vision Streaming Protocol (`gvsp`) Layer 7 wire payload builder.
//!
//! Standard: AIA GigE Vision Standard 2.0 (GVSP, UDP 20202).

use alloc::vec::Vec;

use crate::ast::GvspSpec;
use crate::builders::WireContext;

/// Builds a `gvsp` wire payload from `spec` and `payload_bytes`.
pub fn build_gvsp_payload(
    _ctx: &WireContext<'_>,
    spec: &GvspSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let status = spec.status.unwrap_or(0);
    let blockid = spec.blockid.unwrap_or(1);
    let format = spec.format.unwrap_or(1);
    let packetid = spec.packetid.unwrap_or(0) & 0x00FF_FFFF;
    let payloadtype = spec.payloadtype.unwrap_or(0);
    let has_leader = spec.timestamp.is_some()
        || spec.pixelformat.is_some()
        || spec.sizex.is_some()
        || spec.sizey.is_some()
        || spec.offsetx.is_some()
        || spec.offsety.is_some();

    let pkt_be = packetid.to_be_bytes();
    let mut out = Vec::with_capacity(if has_leader { 40 } else { 16 } + payload_bytes.len());
    out.extend_from_slice(&status.to_be_bytes());
    out.extend_from_slice(&blockid.to_be_bytes());
    out.push(format);
    out.extend_from_slice(&pkt_be[1..4]);
    out.extend_from_slice(&payloadtype.to_be_bytes());
    if has_leader {
        out.extend_from_slice(&[0u8; 2]);
        out.extend_from_slice(&spec.timestamp.unwrap_or(0).to_be_bytes());
        out.extend_from_slice(&spec.pixelformat.unwrap_or(0).to_be_bytes());
        out.extend_from_slice(&spec.sizex.unwrap_or(0).to_be_bytes());
        out.extend_from_slice(&spec.sizey.unwrap_or(0).to_be_bytes());
        out.extend_from_slice(&spec.offsetx.unwrap_or(0).to_be_bytes());
        out.extend_from_slice(&spec.offsety.unwrap_or(0).to_be_bytes());
    } else {
        out.extend_from_slice(&[0u8; 6]);
    }
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
