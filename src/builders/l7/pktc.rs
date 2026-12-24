//! PacketCable KMM Security (`pktc`) wire payload builder.
//!
//! Standard: PacketCable PKT-SP-SEC.

use crate::ast::PktcSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Builds a `pktc` wire payload from `spec` and `payload_bytes`.
pub fn build_pktc_payload(
    _ctx: &WireContext<'_>,
    spec: &PktcSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut kmmid = 7u8;
    if spec.wakeup {
        kmmid = 1;
    }
    if spec.apreq {
        kmmid = 2;
    }
    if spec.aprep {
        kmmid = 3;
    }
    if spec.rekey {
        kmmid = 5;
    }
    if spec.err {
        kmmid = 7;
    }
    if let Some(k) = spec.kmmid {
        kmmid = k;
    }
    let doi = spec.doi.unwrap_or(1);
    let version = spec.version.unwrap_or(0x10);
    let mut body = Vec::with_capacity(8 + payload_bytes.len());
    body.extend_from_slice(&[kmmid, doi, version]);
    if kmmid == 7 {
        body.extend_from_slice(&spec.errcode.unwrap_or(1).to_be_bytes());
    }
    if let Some(ref b) = spec.body {
        body.extend_from_slice(b);
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
