//! Ettus USRP Hardware Driver (UHD Control) (`uhd`) Layer 7 wire payload builder.
//!
//! Standard: Ettus Research USRP UHD UDP Control Protocol (UDP 49152/49153).

use alloc::vec::Vec;

use crate::ast::UhdSpec;
use crate::builders::WireContext;

/// Default zero-modifier `uhd` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `uhd` wire payload from `spec` and `payload_bytes`.
pub fn build_uhd_payload(_ctx: &WireContext<'_>, spec: &UhdSpec, payload_bytes: &[u8]) -> Vec<u8> {
    let _ = spec;
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    body.extend_from_slice(DEFAULT_BODY);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
