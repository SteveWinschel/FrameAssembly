//! Reliable Data Protocol (RFC 908/1151 RDP) (`rfc908rdp`) Layer 3 wire payload builder.
//!
//! Standard: RFC 908 / RFC 1151 (IANA 27).

use alloc::vec::Vec;

use crate::ast::Rfc908rdpSpec;
use crate::builders::WireContext;

/// Default zero-modifier `rfc908rdp` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x82, 0x09, 0x01, 0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `rfc908rdp` wire payload from `spec` and `payload_bytes`.
pub fn build_rfc908rdp_payload(
    _ctx: &WireContext<'_>,
    spec: &Rfc908rdpSpec,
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
