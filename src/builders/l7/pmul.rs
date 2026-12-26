//! NATO ACP 142 P_Mul Reliable Multicast (`pmul`) Layer 7 wire payload builder.
//!
//! Standard: NATO ACP 142 (P_Mul Protocol for Multicast Transfer).

use alloc::vec::Vec;

use crate::ast::PmulSpec;
use crate::builders::WireContext;

/// Default 14-byte ACP 142 payload placeholder.
pub(crate) const DEFAULT_DATA: [u8; 14] = [0x00; 14];
/// Default 16-bit header checksum for the default zero-modifier header.
pub(crate) const DEFAULT_CHECKSUM: u16 = 0xFEDD;

/// Builds a `pmul` wire payload from `spec` and `payload_bytes`.
pub fn build_pmul_payload(
    _ctx: &WireContext<'_>,
    spec: &PmulSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let data = spec.data.as_deref().unwrap_or(&DEFAULT_DATA);
    let total_len = (16 + data.len()).min(u16::MAX as usize) as u16;
    let length = spec.length.unwrap_or(total_len);
    let mut body = Vec::with_capacity(16 + data.len() + payload_bytes.len());
    body.extend_from_slice(&length.to_be_bytes());
    body.push(spec.priority.unwrap_or(0));
    body.push(spec.pdutype.unwrap_or(0));
    body.extend_from_slice(&[0x01, 0x02]);
    body.extend_from_slice(&spec.checksum.unwrap_or(DEFAULT_CHECKSUM).to_be_bytes());
    body.extend_from_slice(&spec.seqno.unwrap_or(1).to_be_bytes());
    body.extend_from_slice(&spec.nopdus.unwrap_or(1).to_be_bytes());
    body.extend_from_slice(&spec.msid.unwrap_or(0).to_be_bytes());
    body.extend_from_slice(data);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
