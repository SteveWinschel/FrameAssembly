//! WAP Wireless Transport Layer Security (WTLS) (`wtls`) Layer 7 wire payload builder.
//!
//! Standard: OMA/WAP WTLS Specification (WAP-261-WTLS, UDP 2949/9202-9203).

use alloc::vec::Vec;

use crate::ast::WtlsSpec;
use crate::builders::WireContext;

/// Default zero-modifier `wtls` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[0x01, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00];

/// Builds a `wtls` wire payload from `spec` and `payload_bytes`.
pub fn build_wtls_payload(
    _ctx: &WireContext<'_>,
    spec: &WtlsSpec,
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
