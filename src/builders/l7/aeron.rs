//! Aeron Reliable UDP Messaging Transport (`aeron`) Layer 7 wire payload builder.
//!
//! Standard: Real Logic Aeron Binary Wire Protocol (UDP 40123).

use alloc::vec::Vec;

use crate::ast::AeronSpec;
use crate::builders::WireContext;

/// Default trailing zero-padded body bytes after the 32-byte Aeron frame header.
const DEFAULT_FRAME_BODY: &[u8] = &[0u8; 28];

/// Builds an `aeron` wire payload from `spec` and `payload_bytes`.
pub fn build_aeron_payload(
    _ctx: &WireContext<'_>,
    spec: &AeronSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let framelen = spec.framelen.unwrap_or(32);
    let version = spec.version.unwrap_or(0);
    let flags = spec.flags.unwrap_or(0xC0);
    let hdrtype = spec.hdrtype.unwrap_or(1);
    let termoffset = spec.termoffset.unwrap_or(0);
    let sessionid = spec.sessionid.unwrap_or(1);
    let streamid = spec.streamid.unwrap_or(1);
    let termid = spec.termid.unwrap_or(1);
    let reserved = spec.reserved.unwrap_or(0);
    let frame_body = spec.body.as_deref().unwrap_or(DEFAULT_FRAME_BODY);

    let mut out = Vec::with_capacity(32 + frame_body.len() + payload_bytes.len());
    out.extend_from_slice(&framelen.to_le_bytes());
    out.push(version);
    out.push(flags);
    out.extend_from_slice(&hdrtype.to_le_bytes());
    out.extend_from_slice(&termoffset.to_le_bytes());
    out.extend_from_slice(&sessionid.to_le_bytes());
    out.extend_from_slice(&streamid.to_le_bytes());
    out.extend_from_slice(&termid.to_le_bytes());
    out.extend_from_slice(&reserved.to_le_bytes());
    out.extend_from_slice(frame_body);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
