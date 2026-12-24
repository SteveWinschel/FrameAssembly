//! Internet Stream Protocol Version 2 (ST2) (`st2`) Layer 3 wire payload builder.
//!
//! Standard: RFC 1819 (IANA 5).

use alloc::vec::Vec;

use crate::ast::St2Spec;
use crate::builders::WireContext;

/// Builds a `st2` wire payload from `spec` and `payload_bytes`.
pub fn build_st2_payload(_ctx: &WireContext<'_>, spec: &St2Spec, payload_bytes: &[u8]) -> Vec<u8> {
    let version = spec.version.unwrap_or(2) & 0x0F;
    let stype = spec.stype.unwrap_or(0) & 0x0F;
    let mut body = Vec::with_capacity(12 + payload_bytes.len());
    body.push((version << 4) | stype);
    body.push(spec.priority.unwrap_or(0));
    body.extend_from_slice(&spec.totlen.unwrap_or(12).to_be_bytes());
    body.extend_from_slice(&spec.sid.unwrap_or(1).to_be_bytes());
    body.extend_from_slice(&spec.hdrcksum.unwrap_or(0).to_be_bytes());
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
