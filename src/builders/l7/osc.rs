//! Open Sound Control (OSC 1.0/1.1) (`osc`) Layer 7 wire payload builder.
//!
//! Standard: Open Sound Control 1.0/1.1 Specification (opensoundcontrol.stanford.edu).

use alloc::vec::Vec;

use crate::ast::OscSpec;
use crate::builders::WireContext;

/// Appends an OSC NUL-terminated string padded to a 4-byte boundary.
fn push_osc_str(out: &mut Vec<u8>, s: &str) {
    out.extend_from_slice(s.as_bytes());
    out.push(0x00);
    while !out.len().is_multiple_of(4) {
        out.push(0x00);
    }
}

/// Builds a `osc` wire payload from `spec` and `payload_bytes`.
pub fn build_osc_payload(
    _ctx: &WireContext<'_>,
    spec: &OscSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(32);
    push_osc_str(&mut msg, spec.path.unwrap_or("/ping"));
    push_osc_str(&mut msg, spec.typetag.unwrap_or(","));
    if let Some(d) = spec.data.as_deref() {
        msg.extend_from_slice(d);
    }
    let length = spec.length.unwrap_or(msg.len() as u32);
    let mut body = Vec::with_capacity(4 + msg.len() + payload_bytes.len());
    body.extend_from_slice(&length.to_be_bytes());
    body.extend_from_slice(&msg);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
