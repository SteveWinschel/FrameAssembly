//! Interlink Protocol (`interlink`) Layer 7 wire payload builder.
//!
//! Standard: Wireshark packet-interlink.c (magic 'IC' UDP framing).

use alloc::vec::Vec;

use crate::ast::InterlinkSpec;
use crate::builders::WireContext;

/// Builds an `interlink` wire payload from `spec` and `payload_bytes`.
pub fn build_interlink_payload(
    _ctx: &WireContext<'_>,
    spec: &InterlinkSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let version = spec.version.unwrap_or(1);
    let cmd = spec.cmd.unwrap_or(1);
    let seqnum = spec.seqnum.unwrap_or(1);
    let flags =
        u8::from(spec.reqack.unwrap_or(false)) | (u8::from(spec.incackport.unwrap_or(false)) << 1);
    let blocktype = spec.blocktype.unwrap_or(0);
    let blockver = spec.blockver.unwrap_or(0);

    let mut out = Vec::with_capacity(16 + payload_bytes.len());
    out.extend_from_slice(b"IC");
    out.extend_from_slice(&version.to_be_bytes());
    out.extend_from_slice(&cmd.to_be_bytes());
    out.extend_from_slice(&seqnum.to_be_bytes());
    out.push(flags);
    out.push(blocktype);
    out.push(blockver);
    out.extend_from_slice(&[0u8; 5]);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
