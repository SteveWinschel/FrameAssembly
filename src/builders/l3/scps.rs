//! Space Communications Protocol Standards NP (SCPS-NP) (`scps`) Layer 3 wire payload builder.
//!
//! Standard: CCSDS 713.0-B-1 / ISO 15891 (IANA 105).

use alloc::vec::Vec;

use crate::ast::ScpsSpec;
use crate::builders::WireContext;

/// Builds a `scps` wire payload from `spec` and `payload_bytes`.
pub fn build_scps_payload(
    _ctx: &WireContext<'_>,
    spec: &ScpsSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let vpi = u16::from(spec.vpi.unwrap_or(6) & 0x07);
    let plen = spec.plen.unwrap_or(5) & 0x1FFF;
    let first = (vpi << 13) | plen;
    let mut body = Vec::with_capacity(5 + payload_bytes.len());
    body.extend_from_slice(&first.to_be_bytes());
    body.push(spec.tpid.unwrap_or(6));
    body.push(spec.control.unwrap_or(0));
    body.push(spec.bqos.unwrap_or(0));
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
