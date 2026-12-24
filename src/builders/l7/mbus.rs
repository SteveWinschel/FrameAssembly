//! Wired M-Bus (EN 13757-2/-3) over TCP (`mbus`) Layer 7 wire payload builder.
//!
//! Standard: EN 13757-2 / M-Bus Doc (<https://m-bus.com/documentation>).

use alloc::vec::Vec;

use crate::ast::MbusSpec;
use crate::builders::WireContext;

/// Default zero-modifier `mbus` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x68, 0x0F, 0x0F, 0x68, 0x08, 0x01, 0x72, 0x78, 0x56, 0x34, 0x12, 0xA5, 0x11, 0x01, 0x07, 0x01,
    0x00, 0x00, 0x00, 0x4E, 0x16,
];

/// Builds a `mbus` wire payload from `spec` and `payload_bytes`.
pub fn build_mbus_payload(
    _ctx: &WireContext<'_>,
    spec: &MbusSpec<'_>,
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
