//! giFT Internet File Transfer (`gift`) Layer 7 wire payload builder.
//!
//! Standard: giFT Interface Protocol (Open Source spec, TCP 1213).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::GiftSpec;
use crate::builders::WireContext;

/// Builds a `gift` wire payload from `spec` and `payload_bytes`.
pub fn build_gift_payload(
    _ctx: &WireContext<'_>,
    spec: &GiftSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let cmd = spec.command.unwrap_or("ATTACH");
    let client = spec.client.unwrap_or("myclient");
    let version = spec.version.unwrap_or("1.0");
    let mut s = String::new();
    let _ = write!(s, "{cmd} client({client}) version({version})");
    if let Some(arg) = spec.arg
        && !arg.is_empty()
    {
        let _ = write!(s, " {arg}");
    }
    s.push_str(";\r\n");
    let mut out = Vec::with_capacity(s.len() + payload_bytes.len());
    out.extend_from_slice(s.as_bytes());
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
