//! FiveCo Legacy Register Access Protocol (`fivecolegacy`) Layer 7 wire payload builder.
//!
//! Standard: FiveCo Legacy Register Access spec (UDP 7010 / TCP 8004,8010).

use alloc::vec::Vec;

use crate::ast::FivecolegacySpec;
use crate::builders::WireContext;

/// Default zero-modifier `fivecolegacy` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFE];

/// Builds a `fivecolegacy` wire payload from `spec` and `payload_bytes`.
pub fn build_fivecolegacy_payload(
    _ctx: &WireContext<'_>,
    spec: &FivecolegacySpec,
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
