//! NATO STANAG 5602 SIMPLE (`simple`) Layer 7 wire payload builder.
//!
//! Standard: NATO STANAG 5602 (Standard Interface for Multiple Platform Link Evaluation).

use alloc::vec::Vec;

use crate::ast::SimpleSpec;
use crate::builders::WireContext;

/// Default zero-modifier `simple` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x49, 0x36, 0x10, 0x00, 0x01, 0x00, 0x01, 0x01, 0x02, 0x01, 0x07, 0x02, 0x00, 0x00, 0x9E, 0x00,
];

/// Default 2-byte zero payload preserved in `DEFAULT_BODY`.
const DEFAULT_DATA: &[u8] = &[0x00, 0x00];

/// Builds a `simple` wire payload from `spec` and `payload_bytes`.
pub fn build_simple_payload(
    _ctx: &WireContext<'_>,
    spec: &SimpleSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == SimpleSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let data = spec.data.as_deref().unwrap_or(DEFAULT_DATA);
    let total = 14usize.saturating_add(data.len());
    let length = spec
        .length
        .unwrap_or_else(|| u16::try_from(total).unwrap_or(u16::MAX));

    let mut out = Vec::with_capacity(total + payload_bytes.len());
    out.push(spec.sync1.unwrap_or(0x49));
    out.push(spec.sync2.unwrap_or(0x36));
    out.extend_from_slice(&length.to_le_bytes());
    out.extend_from_slice(&spec.seqnum.unwrap_or(1).to_le_bytes());
    out.push(spec.srcnode.unwrap_or(1));
    out.push(spec.srcsubnode.unwrap_or(1));
    out.push(spec.dstnode.unwrap_or(2));
    out.push(spec.dstsubnode.unwrap_or(1));
    out.push(spec.pktsize.unwrap_or(7));
    out.push(spec.pkttype.unwrap_or(2));
    out.extend_from_slice(data);
    let csum = out
        .iter()
        .fold(0u16, |acc, &b| acc.wrapping_add(u16::from(b)));
    out.extend_from_slice(&csum.to_le_bytes());
    out.extend_from_slice(payload_bytes);
    out
}
