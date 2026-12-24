//! IPv6 Hop-by-Hop Options Header (`hopopt`) Layer 3 wire payload builder.
//!
//! Standard: RFC 8200 §4.3 / RFC 2711.

use alloc::vec::Vec;

use crate::ast::HopoptSpec;
use crate::builders::WireContext;

/// Builds a `hopopt` wire payload from `spec` and `payload_bytes`.
pub fn build_hopopt_payload(
    _ctx: &WireContext<'_>,
    spec: &HopoptSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let nxthdr = spec.nxthdr.unwrap_or(59);
    let hdrextlen = spec.hdrextlen.unwrap_or(0);
    let opttype = spec.opttype.unwrap_or(5);
    let optlen = spec.optlen.unwrap_or(2);
    let mut body = Vec::with_capacity(8 + payload_bytes.len());
    body.push(nxthdr);
    body.push(hdrextlen);
    body.push(opttype);
    body.push(optlen);
    if opttype == 5 && spec.optdata.is_none() {
        let ralert = spec.ralert.unwrap_or(0);
        body.extend_from_slice(&ralert.to_be_bytes());
        body.extend_from_slice(&[0x01, 0x00]); // PadN(0)
    } else {
        let data = spec.optdata.as_deref().unwrap_or(&[]);
        body.extend_from_slice(data);
        let target = (usize::from(hdrextlen) + 1) * 8;
        if body.len() < target {
            body.resize(target, 0);
        }
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
