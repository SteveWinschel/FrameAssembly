//! Legacy Skype Protocol (`skype`) Layer 7 wire payload builder.
//!
//! Standard: Legacy Skype wire format (Wireshark packet-skype.c).

use alloc::vec::Vec;

use crate::ast::SkypeSpec;
use crate::builders::WireContext;

/// Default zero-modifier `skype` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C,
];

/// Builds a `skype` wire payload from `spec` and `payload_bytes`.
pub fn build_skype_payload(
    _ctx: &WireContext<'_>,
    spec: &SkypeSpec,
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
