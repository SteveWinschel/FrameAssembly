//! Teledyne LeCroy VICP (`vicp`) Layer 7 wire payload builder.
//!
//! Standard: Teledyne LeCroy Virtual Instrument Control Protocol (TCP 1861).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::VicpSpec;
use crate::builders::WireContext;

/// Default zero-modifier `vicp` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x81, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x05, 0x2A, 0x49, 0x44, 0x4E, 0x3F,
];

/// Builds a `vicp` wire payload from `spec` and `payload_bytes`.
pub fn build_vicp_payload(
    _ctx: &WireContext<'_>,
    spec: &VicpSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == VicpSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let raw_data = spec.data.unwrap_or("*IDN?");
    let data = crate::parser::unescape_string(raw_data).unwrap_or_else(|_| String::from(raw_data));
    let length = spec
        .length
        .unwrap_or_else(|| u32::try_from(data.len()).unwrap_or(u32::MAX));
    let mut out = Vec::with_capacity(8 + data.len() + payload_bytes.len());
    out.push(spec.operation.unwrap_or(0x81));
    out.push(spec.version.unwrap_or(1));
    out.push(spec.sequence.unwrap_or(1));
    out.push(spec.unused.unwrap_or(0));
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(data.as_bytes());
    out.extend_from_slice(payload_bytes);
    out
}
