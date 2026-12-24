//! ISO Transport Protocol Class 4 (ISO-TP4) (`isotp4`) Layer 3 wire payload builder.
//!
//! Standard: RFC 905 / ISO/IEC 8073 (IANA 29).

use alloc::vec::Vec;

use crate::ast::Isotp4Spec;
use crate::builders::WireContext;

/// Builds a `isotp4` wire payload from `spec` and `payload_bytes`.
pub fn build_isotp4_payload(
    _ctx: &WireContext<'_>,
    spec: &Isotp4Spec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let li = spec.li.unwrap_or(6);
    let tpducode = spec.tpducode.unwrap_or(0xF0);
    let dstref = spec.dstref.unwrap_or(1);
    let srcref = spec.srcref.unwrap_or(0);
    let tpdunr = spec.tpdunr.unwrap_or(0x80);
    let checksum = spec.checksum.unwrap_or(0);
    let mut body = Vec::with_capacity(9 + payload_bytes.len());
    body.push(li);
    body.push(tpducode);
    body.extend_from_slice(&dstref.to_be_bytes());
    body.extend_from_slice(&srcref.to_be_bytes());
    body.push(tpdunr);
    body.extend_from_slice(&checksum.to_be_bytes());
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
