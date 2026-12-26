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
    if *spec == WimaxmacphySpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let data = spec.data.as_deref().unwrap_or(&[]);
    let length = spec
        .length
        .unwrap_or_else(|| u16::try_from(4usize.saturating_add(data.len())).unwrap_or(u16::MAX));
    let mut out = Vec::with_capacity(4 + data.len() + payload_bytes.len());
    out.push(spec.entityid.unwrap_or(1));
    out.push(spec.msgtype.unwrap_or(2));
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(data);
    out.extend_from_slice(payload_bytes);
    out
}
