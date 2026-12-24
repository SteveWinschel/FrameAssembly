//! WiMAX MAC-PHY over Ethernet (NWGI) (`wimaxmacphy`) Layer 7 wire payload builder.
//!
//! Standard: WiMAX Forum MAC-PHY Interface (Wireshark packet-wimaxmacphy.c).

use alloc::vec::Vec;

use crate::ast::WimaxmacphySpec;
use crate::builders::WireContext;

/// Default zero-modifier `wimaxmacphy` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[0x01, 0x02, 0x00, 0x04];

/// Builds a `wimaxmacphy` wire payload from `spec` and `payload_bytes`.
pub fn build_wimaxmacphy_payload(
    _ctx: &WireContext<'_>,
    spec: &WimaxmacphySpec,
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
