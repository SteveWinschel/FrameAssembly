//! Extreme/Enterasys WASSP (`wassp`) Layer 7 wire payload builder.
//!
//! Standard: Extreme/Enterasys Wireless Access Station Session Protocol (UDP 13907/13910).

use alloc::vec::Vec;

use crate::ast::WasspSpec;
use crate::builders::WireContext;

/// Default zero-modifier `wassp` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x03, 0x01, 0x00, 0x00, 0x00, 0x0C, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Default WASSP TLV payload bytes (8 zero bytes).
const DEFAULT_DATA: &[u8] = &[0u8; 8];

/// Builds a `wassp` wire payload from `spec` and `payload_bytes`.
pub fn build_wassp_payload(
    _ctx: &WireContext<'_>,
    spec: &WasspSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == WasspSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let data = spec.data.as_deref().unwrap_or(DEFAULT_DATA);
    let default_len = if data == DEFAULT_DATA {
        12u16
    } else {
        u16::try_from(6usize.saturating_add(data.len())).unwrap_or(u16::MAX)
    };
    let mut out = Vec::with_capacity(6 + data.len() + payload_bytes.len());
    out.push(spec.version.unwrap_or(3));
    out.push(spec.msgtype.unwrap_or(1));
    out.extend_from_slice(&spec.seqnum.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&spec.length.unwrap_or(default_len).to_be_bytes());
    out.extend_from_slice(data);
    out.extend_from_slice(payload_bytes);
    out
}
