//! AUTOSAR PDU Transport (`pdutransport`) Layer 7 wire payload builder.
//!
//! Standard: AUTOSAR Specification of Socket Adaptor / PDU Transport.

use alloc::vec::Vec;

use crate::ast::PdutransportSpec;
use crate::builders::WireContext;

/// Default zero-modifier `pdutransport` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x04, 0x01, 0x02, 0x03, 0x04,
];

/// Default AUTOSAR PDU payload bytes.
const DEFAULT_DATA: &[u8] = &[0x01, 0x02, 0x03, 0x04];

/// Builds a `pdutransport` wire payload from `spec` and `payload_bytes`.
pub fn build_pdutransport_payload(
    _ctx: &WireContext<'_>,
    spec: &PdutransportSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == PdutransportSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let data = spec.data.as_deref().unwrap_or(DEFAULT_DATA);
    let length = spec
        .length
        .unwrap_or_else(|| u32::try_from(data.len()).unwrap_or(u32::MAX));
    let mut out = Vec::with_capacity(8 + data.len() + payload_bytes.len());
    out.extend_from_slice(&spec.pduid.unwrap_or(1).to_be_bytes());
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(data);
    out.extend_from_slice(payload_bytes);
    out
}
