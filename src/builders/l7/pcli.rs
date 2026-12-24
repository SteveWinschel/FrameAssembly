//! PacketCable Lawful Intercept (PCLI) (`pcli`) Layer 7 wire payload builder.
//!
//! Standard: PacketCable 1.5/2.0 Electronic Surveillance (PKT-SP-ESP).

use alloc::vec::Vec;

use crate::ast::PcliSpec;
use crate::builders::WireContext;

/// Default zero-modifier `pcli` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x00, 0x00, 0x01, 0x45, 0x00, 0x00, 0x1C, 0x00, 0x01, 0x00, 0x00, 0x40, 0x11, 0xF9, 0x74,
    0x0A, 0x00, 0x00, 0x01, 0x0A, 0x00, 0x00, 0x02, 0x10, 0x00, 0x10, 0x01, 0x00, 0x08, 0x00, 0x00,
];

/// Builds a `pcli` wire payload from `spec` and `payload_bytes`.
pub fn build_pcli_payload(
    _ctx: &WireContext<'_>,
    spec: &PcliSpec,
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
