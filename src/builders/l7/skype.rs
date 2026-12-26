//! Legacy Skype Protocol (`skype`) Layer 7 wire payload builder.
//!
//! Standard: Legacy Skype wire format (Wireshark packet-skype.c).

use alloc::vec::Vec;

use crate::ast::SkypeSpec;
use crate::builders::WireContext;

/// Default zero-modifier `skype` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C,
];

/// Default 1-byte encrypted payload preserved in `DEFAULT_BODY`.
const DEFAULT_DATA: &[u8] = &[0x0C];

/// Builds a `skype` wire payload from `spec` and `payload_bytes`.
pub fn build_skype_payload(
    _ctx: &WireContext<'_>,
    spec: &SkypeSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == SkypeSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let data = spec.data.as_deref().unwrap_or(DEFAULT_DATA);
    let mut out = Vec::with_capacity(11 + data.len() + payload_bytes.len());
    out.extend_from_slice(&spec.somid.unwrap_or(0x0102).to_be_bytes());
    out.push(spec.somtype.unwrap_or(0x03));
    out.extend_from_slice(&spec.iv.unwrap_or(0x0405_0607).to_be_bytes());
    out.extend_from_slice(&spec.crc.unwrap_or(0x0809_0A0B).to_be_bytes());
    out.extend_from_slice(data);
    out.extend_from_slice(payload_bytes);
    out
}
