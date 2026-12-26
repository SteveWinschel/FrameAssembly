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
    let opttype = spec.opttype.unwrap_or(5);
    let data = spec.optdata.as_deref().unwrap_or(&[]);
    let optlen = spec.optlen.unwrap_or_else(|| {
        if opttype == 5 && spec.optdata.is_none() {
            2
        } else {
            u8::try_from(data.len()).unwrap_or(u8::MAX)
        }
    });
    let min_hdr_bytes = if opttype == 5 && spec.optdata.is_none() {
        8
    } else {
        4usize.saturating_add(data.len())
    };
    let hdrextlen = spec
        .hdrextlen
        .unwrap_or_else(|| u8::try_from(min_hdr_bytes.div_ceil(8).saturating_sub(1)).unwrap_or(0));
    let target = (usize::from(hdrextlen) + 1) * 8;
    let mut body = Vec::with_capacity(target + payload_bytes.len());
    body.push(nxthdr);
    body.push(hdrextlen);
    body.push(opttype);
    body.push(optlen);
    if opttype == 5 && spec.optdata.is_none() {
        let ralert = spec.ralert.unwrap_or(0);
        body.extend_from_slice(&ralert.to_be_bytes());
        body.extend_from_slice(&[0x01, 0x00]); // PadN(0)
        if body.len() < target {
            body.resize(target, 0);
        }
    } else {
        body.extend_from_slice(data);
        if body.len() < target {
            body.resize(target, 0);
        }
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
