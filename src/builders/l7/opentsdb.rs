//! OpenTSDB Telnet Put Protocol (`opentsdb`) Layer 7 wire payload builder.
//!
//! Standard: OpenTSDB Telnet API Spec (<http://opentsdb.net/docs/build/html/api_telnet/index.html>).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::OpentsdbSpec;
use crate::builders::WireContext;

/// Default zero-modifier `opentsdb` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x70, 0x75, 0x74, 0x20, 0x73, 0x79, 0x73, 0x2E, 0x63, 0x70, 0x75, 0x2E, 0x75, 0x73, 0x65, 0x72,
    0x20, 0x31, 0x37, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x20, 0x34, 0x32, 0x2E, 0x35,
    0x20, 0x68, 0x6F, 0x73, 0x74, 0x3D, 0x77, 0x65, 0x62, 0x30, 0x31, 0x0A,
];

/// Default Unix timestamp (`1_700_000_000`).
const DEFAULT_TIMESTAMP: u64 = 1_700_000_000;

/// Unescapes a `.frasm` string modifier value.
fn dec(raw: &str) -> String {
    crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw))
}

/// Builds a `opentsdb` wire payload from `spec` and `payload_bytes`.
pub fn build_opentsdb_payload(
    _ctx: &WireContext<'_>,
    spec: &OpentsdbSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == OpentsdbSpec::default() {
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

    let command = spec.command.map(dec).unwrap_or_else(|| String::from("put"));
    let mut line = String::with_capacity(64);
    if command == "put" {
        let metric = spec
            .metric
            .map(dec)
            .unwrap_or_else(|| String::from("sys.cpu.user"));
        let ts = spec.timestamp.unwrap_or(DEFAULT_TIMESTAMP);
        let value = spec.value.map(dec).unwrap_or_else(|| String::from("42.5"));
        let tags = spec
            .tags
            .map(dec)
            .unwrap_or_else(|| String::from("host=web01"));
        if tags.is_empty() {
            let _ = writeln!(line, "put {metric} {ts} {value}");
        } else {
            let _ = writeln!(line, "put {metric} {ts} {value} {tags}");
        }
    } else {
        let _ = writeln!(line, "{command}");
    }

    let mut out = Vec::with_capacity(line.len() + payload_bytes.len());
    out.extend_from_slice(line.as_bytes());
    out.extend_from_slice(payload_bytes);
    out
}
