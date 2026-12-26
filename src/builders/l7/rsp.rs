//! RMCP Security-Extensions Protocol (RSP) (`rsp`) Layer 7 wire payload builder.
//!
//! Standard: DMTF Alert Standard Format (ASF) 2.0 RSP (UDP 664, Wireshark packet-rmcp.c).

use alloc::vec::Vec;

use crate::ast::RspSpec;
use crate::builders::WireContext;

/// Default 4-byte RMCP/RSP protected payload placeholder.
pub(crate) const DEFAULT_DATA: [u8; 4] = [0x00; 4];

/// Builds a `rsp` wire payload from `spec` and `payload_bytes`.
pub fn build_rsp_payload(_ctx: &WireContext<'_>, spec: &RspSpec, payload_bytes: &[u8]) -> Vec<u8> {
    let data = spec.data.as_deref().unwrap_or(&DEFAULT_DATA);
    let mut body = Vec::with_capacity(12 + data.len() + payload_bytes.len());
    body.extend_from_slice(&[0x06, 0x00, 0xFF, 0x07]);
    body.extend_from_slice(&spec.sessionid.unwrap_or(0).to_be_bytes());
    body.extend_from_slice(&spec.sequence.unwrap_or(0).to_be_bytes());
    body.extend_from_slice(data);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
