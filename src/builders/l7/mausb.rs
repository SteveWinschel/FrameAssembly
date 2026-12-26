//! Media Agnostic USB (MA-USB) (`mausb`) Layer 7 wire payload builder.
//!
//! Standard: USB-IF Media Agnostic USB (MA-USB) Specification v1.0.

use alloc::vec::Vec;

use crate::ast::MausbSpec;
use crate::builders::WireContext;

/// Builds a `mausb` wire payload from `spec` and `payload_bytes`.
pub fn build_mausb_payload(
    _ctx: &WireContext<'_>,
    spec: &MausbSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let has_ext = spec.devhandle.is_some() || spec.token.is_some() || spec.reqid.is_some();
    let hdr_len: u16 = if has_ext { 17 } else { 12 };
    let mut body = Vec::with_capacity(usize::from(hdr_len) + payload_bytes.len());
    let ver = spec.version.unwrap_or(1) & 0x0F;
    let flags = spec.flags.unwrap_or(0) & 0x0F;
    body.push((flags << 4) | ver);
    body.push(spec.msgtype.unwrap_or(0));
    body.extend_from_slice(&hdr_len.to_le_bytes());
    body.extend_from_slice(&spec.ephandle.unwrap_or(1).to_le_bytes());
    body.push(spec.devaddr.unwrap_or(0));
    body.push(spec.ssid.unwrap_or(0));
    body.push(spec.status.unwrap_or(0));
    let seq = spec.seqnum.unwrap_or(0) & 0x00FF_FFFF;
    let sb = seq.to_le_bytes();
    body.extend_from_slice(&sb[..3]);
    if has_ext {
        body.extend_from_slice(&spec.devhandle.unwrap_or(0).to_le_bytes());
        body.extend_from_slice(&spec.token.unwrap_or(0).to_le_bytes());
        body.push(spec.reqid.unwrap_or(0));
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
