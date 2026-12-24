//! Graphite Carbon Plaintext Protocol (`graphite`) Layer 7 wire payload builder.
//!
//! Standard: Graphite Feeding Your Data Spec (<https://graphite.readthedocs.io/en/latest/feeding-carbon.html>).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::GraphiteSpec;
use crate::builders::WireContext;

/// Builds a `graphite` wire payload from `spec` and `payload_bytes`.
pub fn build_graphite_payload(
    _ctx: &WireContext<'_>,
    spec: &GraphiteSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut line = String::new();
    if let Some(raw) = spec.raw
        && !raw.is_empty()
    {
        let decoded = crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw));
        line.push_str(&decoded);
    } else {
        let metric = spec.metric.unwrap_or("app.cpu.usage");
        let tags = spec.tags.unwrap_or("");
        let value = spec.value.unwrap_or("42.5");
        let ts = spec.timestamp.unwrap_or(1_700_000_000);
        if tags.is_empty() {
            let _ = writeln!(line, "{metric} {value} {ts}");
        } else {
            let _ = writeln!(line, "{metric};{tags} {value} {ts}");
        }
    }
    let mut out = Vec::with_capacity(line.len() + payload_bytes.len());
    out.extend_from_slice(line.as_bytes());
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
