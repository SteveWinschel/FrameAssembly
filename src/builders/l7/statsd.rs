//! StatsD Metrics Protocol (`statsd`) Layer 7 wire payload builder.
//!
//! Standard: Etsy StatsD Metric Specification (<https://github.com/statsd/statsd/blob/master/docs/metric_types.md>).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::StatsdSpec;
use crate::builders::WireContext;

/// Default zero-modifier `statsd` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x68, 0x74, 0x74, 0x70, 0x2E, 0x72, 0x65, 0x71, 0x75, 0x65, 0x73, 0x74, 0x73, 0x3A, 0x31, 0x7C,
    0x63, 0x0A,
];

/// Unescapes a `.frasm` string modifier value.
fn dec(raw: &str) -> String {
    crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw))
}

/// Builds a `statsd` wire payload from `spec` and `payload_bytes`.
pub fn build_statsd_payload(
    _ctx: &WireContext<'_>,
    spec: &StatsdSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == StatsdSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    if let Some(raw) = spec.raw
        && !raw.is_empty()
    {
        let text = dec(raw);
        let mut out = Vec::with_capacity(text.len() + payload_bytes.len());
        out.extend_from_slice(text.as_bytes());
        out.extend_from_slice(payload_bytes);
        return out;
    }

    let metric = spec
        .metric
        .map(dec)
        .unwrap_or_else(|| String::from("http.requests"));
    let value = spec.value.map(dec).unwrap_or_else(|| String::from("1"));
    let mtype = spec.mtype.map(dec).unwrap_or_else(|| String::from("c"));
    let samplerate = spec.samplerate.map(dec).unwrap_or_default();
    let tags = spec.tags.map(dec).unwrap_or_default();

    let mut line = String::with_capacity(32 + metric.len() + value.len() + tags.len());
    let _ = write!(line, "{metric}:{value}|{mtype}");
    if !samplerate.is_empty() {
        if samplerate.starts_with('@') {
            let _ = write!(line, "|{samplerate}");
        } else {
            let _ = write!(line, "|@{samplerate}");
        }
    }
    if !tags.is_empty() {
        if tags.starts_with('#') {
            let _ = write!(line, "|{tags}");
        } else {
            let _ = write!(line, "|#{tags}");
        }
    }
    line.push('\n');

    let mut out = Vec::with_capacity(line.len() + payload_bytes.len());
    out.extend_from_slice(line.as_bytes());
    out.extend_from_slice(payload_bytes);
    out
}
