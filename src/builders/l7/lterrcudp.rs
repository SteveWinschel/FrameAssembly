//! 3GPP LTE RRC over UDP (`lterrcudp`) Layer 7 wire payload builder.
//!
//! Standard: 3GPP TS 36.331 (E-UTRA RRC Unaligned PER over UDP).

use alloc::vec::Vec;

use crate::ast::LterrcudpSpec;
use crate::builders::WireContext;

/// Default zero-modifier `lterrcudp` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[0x00, 0x00, 0x00, 0x00];

/// Builds a `lterrcudp` wire payload from `spec` and `payload_bytes`.
pub fn build_lterrcudp_payload(
    _ctx: &WireContext<'_>,
    spec: &LterrcudpSpec,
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
