//! Homa Low-Latency Datacenter Transport (`homa`) Layer 3 wire payload builder.
//!
//! Standard: draft-ousterhout-tsvwg-homa / Ousterhout HomaModule (IANA 146).

use alloc::vec::Vec;

use crate::ast::HomaSpec;
use crate::builders::WireContext;

/// Builds a `homa` wire payload from `spec` and `payload_bytes`.
pub fn build_homa_payload(
    _ctx: &WireContext<'_>,
    spec: &HomaSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let hsport = spec.hsport.unwrap_or(40000);
    let hdport = spec.hdport.unwrap_or(4000);
    let hseq = spec.hseq.unwrap_or(0);
    let htype = spec.htype.unwrap_or(0x10);
    let doff = spec.doff.unwrap_or(0x60);
    let hflags = spec.hflags.unwrap_or(0);
    let hwindow = spec.hwindow.unwrap_or(0);
    let checksum = spec.checksum.unwrap_or(0);
    let senderid = spec.senderid.unwrap_or(1);
    let mut body = Vec::with_capacity(28 + payload_bytes.len());
    body.extend_from_slice(&hsport.to_be_bytes());
    body.extend_from_slice(&hdport.to_be_bytes());
    body.extend_from_slice(&hseq.to_be_bytes());
    body.extend_from_slice(&[0u8; 3]);
    body.push(htype);
    body.push(doff);
    body.push(hflags);
    body.extend_from_slice(&hwindow.to_be_bytes());
    body.extend_from_slice(&checksum.to_be_bytes());
    body.extend_from_slice(&[0u8; 2]);
    body.extend_from_slice(&senderid.to_be_bytes());
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
