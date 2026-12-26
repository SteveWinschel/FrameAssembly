//! 3GPP MBMS Synchronisation Protocol (SYNC) (`mbmssync`) Layer 7 wire payload builder.
//!
//! Standard: 3GPP TS 25.446 (MBMS Synchronisation Protocol, SYNC).

use alloc::vec::Vec;

use crate::ast::MbmssyncSpec;
use crate::builders::WireContext;

/// Builds a `mbmssync` wire payload from `spec` and `payload_bytes`.
pub fn build_mbmssync_payload(
    _ctx: &WireContext<'_>,
    spec: &MbmssyncSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let data = spec.data.as_deref().unwrap_or(&[]);
    let mut body = Vec::with_capacity(21 + data.len() + payload_bytes.len());
    let pdutype = spec.pdutype.unwrap_or(3) & 0x0F;
    let spare = spec.spare.unwrap_or(0) & 0x0F;
    body.push((pdutype << 4) | spare);
    body.extend_from_slice(&spec.timestamp.unwrap_or(0).to_be_bytes());
    body.extend_from_slice(&spec.pktnr.unwrap_or(0).to_be_bytes());
    body.extend_from_slice(&spec.elapsedoct.unwrap_or(0).to_be_bytes());
    body.extend_from_slice(&[0u8; 10]);
    let hdrcrc = u16::from(spec.hdrcrc.unwrap_or(0) & 0x3F);
    let payloadcrc = spec.payloadcrc.unwrap_or(0) & 0x03FF;
    body.extend_from_slice(&((hdrcrc << 10) | payloadcrc).to_be_bytes());
    body.extend_from_slice(data);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
