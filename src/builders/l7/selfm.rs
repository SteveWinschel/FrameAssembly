//! SEL Fast Meter Protocol (`selfm`) Layer 7 wire payload builder.
//!
//! Standard: Schweitzer Engineering Laboratories SEL Fast Message Protocol (Wireshark packet-selfm.c).

use alloc::vec::Vec;

use crate::ast::SelfmSpec;
use crate::builders::WireContext;

/// Default zero-modifier `selfm` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0xA5, 0x46, 0x0E, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Default 7-byte zero SEL Fast Message payload preserved in `DEFAULT_BODY`.
const DEFAULT_DATA: &[u8] = &[0u8; 7];

/// Builds a `selfm` wire payload from `spec` and `payload_bytes`.
pub fn build_selfm_payload(
    _ctx: &WireContext<'_>,
    spec: &SelfmSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == SelfmSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let data = spec.data.as_deref().unwrap_or(DEFAULT_DATA);
    let total = 7usize.saturating_add(data.len());
    let len = spec
        .length
        .unwrap_or_else(|| u8::try_from(total).unwrap_or(u8::MAX));

    let mut out = Vec::with_capacity(total + payload_bytes.len());
    out.extend_from_slice(&spec.msgtype.unwrap_or(0xA546).to_be_bytes());
    out.push(len);
    out.push(spec.funccode.unwrap_or(0));
    out.push(spec.padbyte.unwrap_or(0));
    out.extend_from_slice(data);
    out.extend_from_slice(&spec.checksum.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(payload_bytes);
    out
}
