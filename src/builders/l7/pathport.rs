//! Pathway Connectivity Pathport DMX-over-Ethernet (`pathport`) Layer 7 wire payload builder.
//!
//! Standard: Pathway Connectivity Pathport protocol (Wireshark packet-pathport.c).

use alloc::vec::Vec;

use crate::ast::PathportSpec;
use crate::builders::WireContext;

/// Builds a `pathport` wire payload from `spec` and `payload_bytes`.
pub fn build_pathport_payload(
    _ctx: &WireContext<'_>,
    spec: &PathportSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let data = spec.data.as_deref();
    let pdu_len = spec
        .len
        .unwrap_or_else(|| data.map_or(0, |d| d.len().min(u16::MAX as usize) as u16));
    let tail_len = data.map_or(8, <[u8]>::len);
    let mut body = Vec::with_capacity(20 + tail_len + payload_bytes.len());
    body.extend_from_slice(&spec.prot.unwrap_or(0xED01).to_be_bytes());
    body.push(spec.resv.unwrap_or(0));
    body.push(spec.version.unwrap_or(1));
    body.extend_from_slice(&spec.seqnum.unwrap_or(0).to_be_bytes());
    body.extend_from_slice(&spec.srcid.unwrap_or(1).to_be_bytes());
    body.extend_from_slice(&spec.dstid.unwrap_or(2).to_be_bytes());
    body.extend_from_slice(&spec.pdu.unwrap_or(0).to_be_bytes());
    body.extend_from_slice(&pdu_len.to_be_bytes());
    if let Some(d) = data {
        body.extend_from_slice(d);
    } else {
        body.extend_from_slice(&[0u8; 8]);
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
