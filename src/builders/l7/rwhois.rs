//! Referral Whois (RWhois v1.5) (`rwhois`) Layer 7 wire payload builder.
//!
//! Standard: RFC 2167 (<https://datatracker.ietf.org/doc/html/rfc2167>).

use alloc::vec::Vec;

use crate::ast::RwhoisSpec;
use crate::builders::WireContext;

/// Default zero-modifier `rwhois` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x31, 0x30, 0x2E, 0x30, 0x2E, 0x30, 0x2E, 0x30, 0x2F, 0x32, 0x34, 0x0D, 0x0A,
];

/// Builds a `rwhois` wire payload from `spec` and `payload_bytes`.
pub fn build_rwhois_payload(
    _ctx: &WireContext<'_>,
    spec: &RwhoisSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let _ = spec;
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    body.extend_from_slice(DEFAULT_BODY);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
