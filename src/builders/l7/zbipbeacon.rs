//! ZigBee IP Beacon (`zbipbeacon`) Layer 7 wire payload builder.
//!
//! Standard: ZigBee IP / IEEE 802.15.4 Beacon (protocol ID 0x02).

use alloc::vec::Vec;

use crate::ast::ZbipbeaconSpec;
use crate::builders::WireContext;
use crate::builders::carriers::{build_zep_v2_data, crc16_ieee802154};

/// Default zero-modifier `zbipbeacon` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x45, 0x58, 0x02, 0x01, 0x0B, 0x00, 0x01, 0x01, 0xC8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x20,
    0x00, 0x80, 0x01, 0x34, 0x12, 0x01, 0x00, 0xFF, 0xFF, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xB9, 0x9A,
];

/// Builds a `zbipbeacon` wire payload from `spec` and `payload_bytes`.
pub fn build_zbipbeacon_payload(
    _ctx: &WireContext<'_>,
    spec: &ZbipbeaconSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let protoid = spec.protoid.unwrap_or(2);
    let mut psdu = DEFAULT_BODY
        .get(32..DEFAULT_BODY.len().saturating_sub(2))
        .unwrap_or(&[])
        .to_vec();
    if let Some(p) = psdu.get_mut(11) {
        *p = protoid;
    }
    let fcs = crc16_ieee802154(&psdu);
    psdu.extend_from_slice(&fcs.to_le_bytes());
    let mut body = build_zep_v2_data(11, 1, 1, &psdu);
    if let Some(lqi_byte) = body.get_mut(8) {
        *lqi_byte = 200;
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
