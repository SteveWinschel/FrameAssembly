//! Microsoft Media Server Protocol (MMS) (`msmms`) wire payload builder.
//!
//! Standard: MS-MMSP (TCP/UDP `1755`, signature `0xB00BFACE`).

use crate::ast::MsmmsSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Default 8-byte trailing data field.
const DEFAULT_DATA: &[u8] = &[0; 8];

/// Builds an `msmms` wire payload from `spec` and `payload_bytes`.
pub fn build_msmms_payload(
    _ctx: &WireContext<'_>,
    spec: &MsmmsSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let data = spec.data.as_deref().unwrap_or(DEFAULT_DATA);
    let rem_len = 24usize.saturating_add(data.len()) as u32;
    let blocks = spec.blocks.unwrap_or(2);
    let mut out = Vec::with_capacity(40 + data.len() + payload_bytes.len());
    out.extend_from_slice(&spec.rep.unwrap_or(1).to_le_bytes());
    out.extend_from_slice(&spec.signature.unwrap_or(0xB00B_FACE).to_le_bytes());
    out.extend_from_slice(&rem_len.to_le_bytes());
    out.extend_from_slice(&spec.protoid.unwrap_or(0x2053_4D4D).to_le_bytes());
    out.extend_from_slice(&blocks.to_le_bytes());
    out.extend_from_slice(&spec.seqno.unwrap_or(0).to_le_bytes());
    out.extend_from_slice(&spec.timestamp.unwrap_or(0x0003_0001).to_le_bytes());
    out.extend_from_slice(&spec.prefix.unwrap_or(0).to_le_bytes());
    out.extend_from_slice(&spec.cmd.unwrap_or(0).to_le_bytes());
    out.extend_from_slice(&spec.cmddir.unwrap_or(0).to_le_bytes());
    out.extend_from_slice(data);
    out.extend_from_slice(payload_bytes);
    out
}
