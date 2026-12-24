//! ECMA-269/323/354 CSTA XML over TCP (`csta`) Layer 7 wire payload builder.
//!
//! Standard: ECMA-354 / ECMA-323 (<https://www.ecma-international.org/publications-and-standards/standards/ecma-354/>).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::CstaSpec;
use crate::builders::WireContext;

/// Default CSTA XML body.
const DEFAULT_XML: &str = r#"<StartApplicationSession xmlns="ecma-354"/>"#;

/// Builds a `csta` wire payload from `spec` and `payload_bytes`.
pub fn build_csta_payload(
    _ctx: &WireContext<'_>,
    spec: &CstaSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let ver = spec.cstaversion.unwrap_or(0);
    let mut inv = *b"0001";
    let ib = spec.invokeid.unwrap_or("0001").as_bytes();
    let n = ib.len().min(4);
    inv[..n].copy_from_slice(&ib[..n]);
    let xml = match spec.xmlbody {
        Some(raw) => crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw)),
        None => String::from(DEFAULT_XML),
    };
    let total = u16::try_from(8usize.saturating_add(xml.len())).unwrap_or(u16::MAX);
    let mut out = Vec::with_capacity(8 + xml.len() + payload_bytes.len());
    out.extend_from_slice(&ver.to_be_bytes());
    out.extend_from_slice(&total.to_be_bytes());
    out.extend_from_slice(&inv);
    out.extend_from_slice(xml.as_bytes());
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
