//! Finger User Information Protocol (`finger`) Layer 7 wire payload builder.
//!
//! Standard: RFC 1288 Finger Protocol (TCP 79).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::FingerSpec;
use crate::builders::WireContext;

/// Builds a `finger` wire payload from `spec` and `payload_bytes`.
pub fn build_finger_payload(
    _ctx: &WireContext<'_>,
    spec: &FingerSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut s = String::new();
    if let Some(resp) = spec.response
        && !resp.is_empty()
    {
        let decoded = crate::parser::unescape_string(resp).unwrap_or_else(|_| String::from(resp));
        s.push_str(&decoded);
    } else {
        let _ = write!(s, "{}\r\n", spec.query.unwrap_or("user"));
    }
    let mut out = Vec::with_capacity(s.len() + payload_bytes.len());
    out.extend_from_slice(s.as_bytes());
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
