//! RMCP Security-Extensions Protocol (RSP) (`rsp`) Layer 7 wire payload builder.
//!
//! Standard: DMTF Alert Standard Format (ASF) 2.0 RSP (UDP 664, Wireshark packet-rmcp.c).

use alloc::vec::Vec;

use crate::ast::RspSpec;
use crate::builders::WireContext;

/// Default zero-modifier `rsp` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x06, 0x00, 0xFF, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `rsp` wire payload from `spec` and `payload_bytes`.
pub fn build_rsp_payload(_ctx: &WireContext<'_>, spec: &RspSpec, payload_bytes: &[u8]) -> Vec<u8> {
    let _ = spec;
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    body.extend_from_slice(DEFAULT_BODY);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
