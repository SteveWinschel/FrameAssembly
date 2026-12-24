//! PacketCable Call Content Connection (pkt_ccc) (`pktccc`) Layer 7 wire payload builder.
//!
//! Standard: PacketCable 1.5 Electronic Surveillance CCC (PKT-SP-ESP).

use alloc::vec::Vec;

use crate::ast::PktcccSpec;
use crate::builders::WireContext;

/// Default zero-modifier `pktccc` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xA0,
    0x12, 0x34, 0x56, 0x78, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF,
];

/// Default intercepted RTP/media bytes.
const DEFAULT_DATA: &[u8] = &[
    0x80, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xA0, 0x12, 0x34, 0x56, 0x78, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
];

/// Builds a `pktccc` wire payload from `spec` and `payload_bytes`.
pub fn build_pktccc_payload(
    _ctx: &WireContext<'_>,
    spec: &PktcccSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == PktcccSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let data = spec.data.as_deref().unwrap_or(DEFAULT_DATA);
    let mut out = Vec::with_capacity(8 + data.len() + payload_bytes.len());
    out.extend_from_slice(&spec.cccid.unwrap_or(1).to_be_bytes());
    out.extend_from_slice(&spec.ts.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(data);
    out.extend_from_slice(payload_bytes);
    out
}
