//! Prometheus / OpenMetrics Text Exposition (`prometheus`) Layer 7 wire payload builder.
//!
//! Standard: OpenMetrics 1.0 / RFC 9308-style Text Format (<https://github.com/OpenObservability/OpenMetrics/blob/main/specification/OpenMetrics.md>).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::PrometheusSpec;
use crate::builders::WireContext;

/// Default zero-modifier `prometheus` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x47, 0x45, 0x54, 0x20, 0x2F, 0x6D, 0x65, 0x74, 0x72, 0x69, 0x63, 0x73, 0x20, 0x48, 0x54, 0x54,
    0x50, 0x2F, 0x31, 0x2E, 0x31, 0x0D, 0x0A, 0x48, 0x6F, 0x73, 0x74, 0x3A, 0x20, 0x6E, 0x6F, 0x64,
    0x65, 0x2E, 0x65, 0x78, 0x61, 0x6D, 0x70, 0x6C, 0x65, 0x2E, 0x74, 0x65, 0x73, 0x74, 0x3A, 0x39,
    0x31, 0x30, 0x30, 0x0D, 0x0A, 0x41, 0x63, 0x63, 0x65, 0x70, 0x74, 0x3A, 0x20, 0x61, 0x70, 0x70,
    0x6C, 0x69, 0x63, 0x61, 0x74, 0x69, 0x6F, 0x6E, 0x2F, 0x6F, 0x70, 0x65, 0x6E, 0x6D, 0x65, 0x74,
    0x72, 0x69, 0x63, 0x73, 0x2D, 0x74, 0x65, 0x78, 0x74, 0x3B, 0x76, 0x65, 0x72, 0x73, 0x69, 0x6F,
    0x6E, 0x3D, 0x31, 0x2E, 0x30, 0x2E, 0x30, 0x0D, 0x0A, 0x43, 0x6F, 0x6E, 0x6E, 0x65, 0x63, 0x74,
    0x69, 0x6F, 0x6E, 0x3A, 0x20, 0x63, 0x6C, 0x6F, 0x73, 0x65, 0x0D, 0x0A, 0x0D, 0x0A,
];

/// Unescapes a `.frasm` string modifier value.
fn dec(raw: &str) -> String {
    crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw))
}

/// Returns the HTTP reason phrase for `status`.
fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        500 => "Internal Server Error",
        _ => "Status",
    }
}

/// Builds a `prometheus` wire payload from `spec` and `payload_bytes`.
pub fn build_prometheus_payload(
    _ctx: &WireContext<'_>,
    spec: &PrometheusSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == PrometheusSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let method = spec.method.map(dec).unwrap_or_else(|| String::from("GET"));
    let uri = spec
        .uri
        .map(dec)
        .unwrap_or_else(|| String::from("/metrics"));
    let hosthdr = spec
        .hosthdr
        .map(dec)
        .unwrap_or_else(|| String::from("node.example.test:9100"));
    let metric = spec.metric.map(dec).unwrap_or_default();
    let mtype = spec
        .mtype
        .map(dec)
        .unwrap_or_else(|| String::from("counter"));
    let labels = spec.labels.map(dec).unwrap_or_default();
    let value = spec.value.map(dec).unwrap_or_default();
    let body = spec.body.map(dec).unwrap_or_default();

    let rendered_body = if !body.is_empty() {
        body
    } else if !metric.is_empty() {
        let v = if value.is_empty() {
            "1"
        } else {
            value.as_str()
        };
        alloc::format!("# TYPE {metric} {mtype}\n{metric}{labels} {v}\n# EOF\n")
    } else {
        String::new()
    };

    let mut http = String::with_capacity(140 + rendered_body.len());
    if let Some(status) = spec.status
        && status != 0
    {
        let _ = write!(
            http,
            "HTTP/1.1 {status} {}\r\nContent-Type: application/openmetrics-text;version=1.0.0\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{rendered_body}",
            reason_phrase(status),
            rendered_body.len()
        );
    } else {
        let _ = write!(
            http,
            "{method} {uri} HTTP/1.1\r\nHost: {hosthdr}\r\nAccept: application/openmetrics-text;version=1.0.0\r\n"
        );
        if !rendered_body.is_empty() {
            let _ = write!(http, "Content-Length: {}\r\n", rendered_body.len());
        }
        http.push_str("Connection: close\r\n\r\n");
        http.push_str(&rendered_body);
    }

    let mut out = Vec::with_capacity(http.len() + payload_bytes.len());
    out.extend_from_slice(http.as_bytes());
    out.extend_from_slice(payload_bytes);
    out
}
