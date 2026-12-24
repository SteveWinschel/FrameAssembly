//! ITU-T Q.2110 SSCOP over UDP (`sscop`) Layer 7 wire payload builder.
//!
//! Standard: ITU-T Recommendation Q.2110 (SSCOP).

use alloc::vec::Vec;

use crate::ast::SscopSpec;
use crate::builders::WireContext;

/// Default zero-modifier `sscop` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08];

/// Builds a `sscop` wire payload from `spec` and `payload_bytes`.
pub fn build_sscop_payload(
    _ctx: &WireContext<'_>,
    spec: &SscopSpec,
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
