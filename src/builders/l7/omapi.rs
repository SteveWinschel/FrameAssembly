//! ISC OMAPI (Object Management API) (`omapi`) wire payload builder.
//!
//! Standard: ISC DHCP OMAPI (TCP `7911`).

use crate::ast::OmapiSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Parses an OMAPI opcode keyword or numeric `u32`.
fn parse_opcode(val: &str) -> u32 {
    match val {
        "open" => 1,
        "refresh" => 2,
        "update" => 3,
        "notify" => 4,
        "status" => 5,
        "delete" => 6,
        other => other.parse::<u32>().unwrap_or(5),
    }
}

/// Builds an `omapi` wire payload from `spec` and `payload_bytes`.
pub fn build_omapi_payload(
    _ctx: &WireContext<'_>,
    spec: &OmapiSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let has_msg = spec.authid.is_some()
        || spec.authlen.is_some()
        || spec.opcode.is_some()
        || spec.handle.is_some()
        || spec.tid.is_some()
        || spec.rid.is_some()
        || spec.objname.is_some_and(|s| !s.is_empty())
        || spec.data.as_deref().is_some_and(|b| !b.is_empty());

    let mut out = Vec::with_capacity(48 + payload_bytes.len());
    out.extend_from_slice(&spec.version.unwrap_or(100).to_be_bytes());
    out.extend_from_slice(&spec.hdrlen.unwrap_or(24).to_be_bytes());
    if has_msg {
        out.extend_from_slice(&spec.authid.unwrap_or(0).to_be_bytes());
        out.extend_from_slice(&spec.authlen.unwrap_or(0).to_be_bytes());
        out.extend_from_slice(&spec.opcode.map_or(5, parse_opcode).to_be_bytes());
        out.extend_from_slice(&spec.handle.unwrap_or(0).to_be_bytes());
        out.extend_from_slice(&spec.tid.unwrap_or(0).to_be_bytes());
        out.extend_from_slice(&spec.rid.unwrap_or(0).to_be_bytes());
        if let Some(obj) = spec.objname.filter(|s| !s.is_empty()) {
            out.extend_from_slice(obj.as_bytes());
        }
        if let Some(d) = spec.data.as_deref().filter(|b| !b.is_empty()) {
            out.extend_from_slice(d);
        }
    }
    out.extend_from_slice(payload_bytes);
    out
}
