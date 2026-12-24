//! Network Voice Protocol II (NVP-II) (`nvp2`) Layer 3 wire payload builder.
//!
//! Standard: RFC 741 (IANA 11).

use alloc::vec::Vec;

use crate::ast::Nvp2Spec;
use crate::builders::WireContext;

/// Builds a `nvp2` wire payload from `spec` and `payload_bytes`.
pub fn build_nvp2_payload(
    _ctx: &WireContext<'_>,
    spec: &Nvp2Spec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let samples = spec.samples.as_deref().unwrap_or(&[]);
    let mut body = Vec::with_capacity(4 + samples.len() + payload_bytes.len());
    body.push(spec.cmd.unwrap_or(16));
    body.push(spec.subcmd.unwrap_or(0));
    body.extend_from_slice(&spec.pktlen.unwrap_or(4).to_be_bytes());
    body.extend_from_slice(samples);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
