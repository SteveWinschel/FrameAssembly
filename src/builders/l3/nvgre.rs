//! Network Virtualization Using GRE (NVGRE) (`nvgre`) Layer 3 wire payload builder.
//!
//! Standard: RFC 7637 (IP proto 47, GRE K=1, Protocol=0x6558).

use alloc::vec::Vec;

use crate::ast::NvgreSpec;
use crate::builders::WireContext;

/// Default zero-modifier `nvgre` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x20, 0x00, 0x65, 0x58, 0x00, 0x00, 0x64, 0x00, 0x00, 0x00, 0x5E, 0x00, 0x01, 0x01, 0x00, 0x00,
    0x5E, 0x00, 0x01, 0x02, 0x08, 0x00, 0x45, 0x00, 0x00, 0x1C, 0x00, 0x01, 0x00, 0x00, 0x40, 0x11,
    0x66, 0xCE, 0x0A, 0x00, 0x00, 0x01, 0x0A, 0x00, 0x00, 0x02, 0x04, 0xD2, 0x16, 0x2E, 0x00, 0x08,
    0x00, 0x00,
];

/// Builds a `nvgre` wire payload from `spec` and `payload_bytes`.
pub fn build_nvgre_payload(
    _ctx: &WireContext<'_>,
    spec: &NvgreSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let vsid = spec.vsid.unwrap_or(100) & 0x00FF_FFFF;
    let flowid = spec.flowid.unwrap_or(0);
    let inner = spec.innerframe.as_deref().unwrap_or(&DEFAULT_BODY[8..]);
    let mut body = Vec::with_capacity(8 + inner.len() + payload_bytes.len());
    body.extend_from_slice(&[0x20, 0x00, 0x65, 0x58]);
    let vb = vsid.to_be_bytes();
    body.extend_from_slice(&vb[1..4]);
    body.push(flowid);
    body.extend_from_slice(inner);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
