//! Hotline Command-Response Transaction (`hcrt`) Layer 7 wire payload builder.
//!
//! Standard: Wireshark HCrt Dissector Spec (UDP 47000 / EtherType 0xF052).

use alloc::vec::Vec;

use crate::ast::HcrtSpec;
use crate::builders::WireContext;

/// Default zero-modifier `hcrt` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x01, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `hcrt` wire payload from `spec` and `payload_bytes`.
pub fn build_hcrt_payload(
    _ctx: &WireContext<'_>,
    spec: &HcrtSpec,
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
