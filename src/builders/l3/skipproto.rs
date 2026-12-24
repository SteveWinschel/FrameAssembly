//! Simple Key-Management for IP (SKIP) (`skipproto`) Layer 3 wire payload builder.
//!
//! Standard: RFC 2356 (IANA 57).

use alloc::vec::Vec;

use crate::ast::SkipprotoSpec;
use crate::builders::WireContext;

/// Builds a `skipproto` wire payload from `spec` and `payload_bytes`.
pub fn build_skipproto_payload(
    _ctx: &WireContext<'_>,
    spec: &SkipprotoSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let version = spec.version.unwrap_or(1) & 0x0F;
    let mkid = spec.mkid.as_deref().unwrap_or(&[]);
    let mut body = Vec::with_capacity(8 + mkid.len() + payload_bytes.len());
    body.push(version << 4);
    body.push(spec.kijalg.unwrap_or(0));
    body.push(spec.kpalg.unwrap_or(1));
    body.push(spec.miralg.unwrap_or(1));
    body.push(spec.nsid.unwrap_or(1));
    body.push(spec.ndid.unwrap_or(1));
    body.push(0);
    body.push(spec.nxthdr.unwrap_or(59));
    body.extend_from_slice(mkid);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
