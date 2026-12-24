//! Cross Net Debugger (XNET) (`xnet`) Layer 3 wire payload builder.
//!
//! Standard: IEN 158 (IANA 15).

use alloc::vec::Vec;

use crate::ast::XnetSpec;
use crate::builders::WireContext;

/// Builds a `xnet` wire payload from `spec` and `payload_bytes`.
pub fn build_xnet_payload(
    _ctx: &WireContext<'_>,
    spec: &XnetSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut body = Vec::with_capacity(6 + payload_bytes.len());
    body.push(spec.opcode.unwrap_or(1));
    body.push(spec.flags.unwrap_or(0));
    body.extend_from_slice(&spec.sessionid.unwrap_or(0).to_be_bytes());
    body.extend_from_slice(&spec.seqnum.unwrap_or(0).to_be_bytes());
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
