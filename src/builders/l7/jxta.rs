//! JXTA P2P (`jxta`) Layer 7 wire payload builder.
//!
//! Standard: Project JXTA 2.0 Protocols Specification (TCP 9701).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::JxtaSpec;
use crate::builders::WireContext;

/// Builds a `jxta` wire payload from `spec` and `payload_bytes`.
pub fn build_jxta_payload(
    _ctx: &WireContext<'_>,
    spec: &JxtaSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut line = String::new();
    let _ = write!(
        line,
        "JXTAHELLO {} {} {} {} {}\r\n",
        spec.dstaddr.unwrap_or("urn:jxta:uuid-1"),
        spec.pubaddr.unwrap_or("urn:jxta:uuid-2"),
        spec.peerid.unwrap_or("urn:jxta:uuid-3"),
        u8::from(spec.noprop.unwrap_or(false)),
        spec.msgver.unwrap_or("3.0"),
    );
    let mut out = Vec::with_capacity(line.len() + payload_bytes.len());
    out.extend_from_slice(line.as_bytes());
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
