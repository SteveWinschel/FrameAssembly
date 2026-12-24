//! Time Protocol (RFC 868) (`timeproto`) Layer 7 wire payload builder.
//!
//! Standard: RFC 868 (Time Protocol, TCP/UDP 37).

use alloc::vec::Vec;

use crate::ast::TimeprotoSpec;
use crate::builders::WireContext;

/// Default zero-modifier `timeproto` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[0xE8, 0x75, 0x47, 0x00];

/// Default RFC 868 timestamp (`3_900_000_000`).
const DEFAULT_TIMESTAMP: u32 = 3_900_000_000;

/// Builds a `timeproto` wire payload from `spec` and `payload_bytes`.
pub fn build_timeproto_payload(
    _ctx: &WireContext<'_>,
    spec: &TimeprotoSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == TimeprotoSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let ts = spec.timestamp.unwrap_or(DEFAULT_TIMESTAMP);
    let mut out = Vec::with_capacity(4 + payload_bytes.len());
    out.extend_from_slice(&ts.to_be_bytes());
    out.extend_from_slice(payload_bytes);
    out
}
