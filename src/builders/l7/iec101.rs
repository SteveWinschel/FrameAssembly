//! IEC 60870-5-101 (`iec101`) Layer 7 wire payload builder.
//!
//! Standard: IEC 60870-5-101 Telecontrol Protocol (FT1.2 over TCP).

use alloc::vec::Vec;

use crate::ast::Iec101Spec;
use crate::builders::WireContext;

/// Default zero-modifier `iec101` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x68, 0x09, 0x09, 0x68, 0x49, 0x01, 0x64, 0x01, 0x06, 0x01, 0x00, 0x00, 0x14, 0xCA, 0x16,
];

/// Builds a `iec101` wire payload from `spec` and `payload_bytes`.
pub fn build_iec101_payload(
    _ctx: &WireContext<'_>,
    spec: &Iec101Spec,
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
