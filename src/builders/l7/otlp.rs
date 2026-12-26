//! OpenTelemetry Protocol (OTLP/HTTP) (`otlp`) Layer 7 wire payload builder.
//!
//! Standard: OpenTelemetry OTLP Specification (<https://opentelemetry.io/docs/specs/otlp/>).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::OtlpSpec;
use crate::builders::WireContext;

/// Builds a `otlp` wire payload from `spec` and `payload_bytes`.
pub fn build_otlp_payload(
    _ctx: &WireContext<'_>,
    spec: &OtlpSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let signal = spec.signal.unwrap_or("traces");
    let ctype = spec.contenttype.unwrap_or("application/json");
    let body_str = if let Some(b) = spec.body {
        String::from(b)
    } else if spec.traceid.is_some() || spec.spanid.is_some() || spec.spanname.is_some() {
        let mut s = String::from("{\"resourceSpans\":[{\"scopeSpans\":[{\"spans\":[{");
        let mut first = true;
        if let Some(tid) = spec.traceid {
            let _ = write!(s, "\"traceId\":\"{tid}\"");
            first = false;
        }
        if let Some(sid) = spec.spanid {
            if !first {
                s.push(',');
            }
            let _ = write!(s, "\"spanId\":\"{sid}\"");
            first = false;
        }
        if let Some(name) = spec.spanname {
            if !first {
                s.push(',');
            }
            let _ = write!(s, "\"name\":\"{name}\"");
        }
        s.push_str("}]}]}]}");
        s
    } else {
        match signal {
            "metrics" => String::from("{\"resourceMetrics\":[]}"),
            "logs" => String::from("{\"resourceLogs\":[]}"),
            _ => String::from("{\"resourceSpans\":[]}"),
        }
    };
    let mut head = String::new();
    if let Some(status) = spec.status {
        let reason = match status {
            200 => "OK",
            400 => "Bad Request",
            500 => "Internal Server Error",
            _ => "OK",
        };
        let _ = write!(
            head,
            "HTTP/1.1 {status} {reason}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body_str.len()
        );
    } else {
        let method = spec.method.unwrap_or("POST");
        let default_uri = match signal {
            "metrics" => "/v1/metrics",
            "logs" => "/v1/logs",
            _ => "/v1/traces",
        };
        let uri = spec.uri.unwrap_or(default_uri);
        let hosthdr = spec.hosthdr.unwrap_or("otel.example.test:4318");
        let _ = write!(
            head,
            "{method} {uri} HTTP/1.1\r\nHost: {hosthdr}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body_str.len()
        );
    }
    let mut out = Vec::with_capacity(head.len() + body_str.len() + payload_bytes.len());
    out.extend_from_slice(head.as_bytes());
    out.extend_from_slice(body_str.as_bytes());
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
