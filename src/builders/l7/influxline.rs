//! InfluxDB Line Protocol (HTTP/UDP) (`influxline`) Layer 7 wire payload builder.
//!
//! Standard: InfluxDB v2/v3 Line Protocol (<https://docs.influxdata.com/influxdb/v2/reference/syntax/line-protocol/>).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::InfluxlineSpec;
use crate::builders::WireContext;

/// Builds an `influxline` wire payload from `spec` and `payload_bytes`.
pub fn build_influxline_payload(
    _ctx: &WireContext<'_>,
    spec: &InfluxlineSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let status = spec.status.unwrap_or(0);
    let meas = spec.measurement.unwrap_or("cpu");
    let tags = spec.tags.unwrap_or("host=srv1");
    let fields = spec.fields.unwrap_or("usage=42.5");
    let ts = spec.timestamp.unwrap_or(1_700_000_000);
    let mut line = String::new();
    if tags.is_empty() {
        let _ = writeln!(line, "{meas} {fields} {ts}");
    } else {
        let _ = writeln!(line, "{meas},{tags} {fields} {ts}");
    }
    let mut head = String::new();
    if status != 0 {
        let _ = write!(
            head,
            "HTTP/1.1 {status} No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
    } else {
        let method = spec.method.unwrap_or("POST");
        let org = spec.org.unwrap_or("acme");
        let bucket = spec.bucket.unwrap_or("metrics");
        let prec = spec.precision.unwrap_or("s");
        let host = spec.hosthdr.unwrap_or("influx.example.test:8086");
        let _ = write!(
            head,
            "{method} /api/v2/write?org={org}&bucket={bucket}&precision={prec} HTTP/1.1\r\nHost: {host}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            line.len()
        );
    }
    let mut out = Vec::with_capacity(head.len() + line.len() + payload_bytes.len());
    out.extend_from_slice(head.as_bytes());
    if status == 0 {
        out.extend_from_slice(line.as_bytes());
    }
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
