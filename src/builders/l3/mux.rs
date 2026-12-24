//! Multiplexing Protocol (IEN 90 MUX) (`mux`) Layer 3 wire payload builder.
//!
//! Standard: IEN 90 (IANA 18).

use alloc::vec::Vec;

use crate::ast::MuxSpec;
use crate::builders::WireContext;

/// Builds a `mux` wire payload from `spec` and `payload_bytes`.
pub fn build_mux_payload(_ctx: &WireContext<'_>, spec: &MuxSpec, payload_bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(4 + payload_bytes.len());
    body.push(spec.proto.unwrap_or(17));
    body.push(spec.flags.unwrap_or(0));
    body.extend_from_slice(&spec.datalen.unwrap_or(4).to_be_bytes());
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
