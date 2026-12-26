//! OpenTelemetry Protocol (OTLP/HTTP) (`otlp`) reverse decompiler.
//!
//! Standard: OpenTelemetry OTLP Specification (<https://opentelemetry.io/docs/specs/otlp/>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::l7::split_crlf_headers;
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Returns the first matching HTTP header value using ASCII case-insensitive name comparison.
fn header_value<'a>(hdrs: &'a str, target_name: &str) -> Option<&'a str> {
    for line in hdrs.lines().skip(1) {
        if let Some((name, val)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case(target_name)
        {
            return Some(val.trim());
        }
    }
    None
}

/// Attempts to dissect a `otlp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_otlp(payload: &[u8]) -> Option<ProtocolDissection> {
    let (hdrs, body) = split_crlf_headers(payload)?;
    let first = hdrs.lines().next()?;
    let ctype = header_value(hdrs, "Content-Type").unwrap_or("application/json");
    let clen = header_value(hdrs, "Content-Length").and_then(|v| v.parse::<usize>().ok());
    let (msg_body, residual) = match clen {
        Some(n) if n <= body.len() => (body.get(..n)?, body.get(n..)?),
        _ => (body, &[][..]),
    };
    let body_str = core::str::from_utf8(msg_body).ok()?;
    let mut t = String::from("otlp");
    let default_body = if let Some(rest) = first.strip_prefix("HTTP/1.") {
        if !ctype.starts_with("application/x-protobuf")
            && !body_str.contains("resourceSpans")
            && !body_str.contains("resourceMetrics")
            && !body_str.contains("resourceLogs")
            && !body_str.contains("partialSuccess")
        {
            return None;
        }
        let status = rest.split_whitespace().nth(1)?.parse::<u16>().ok()?;
        push_if(&mut t, "status", status, 0);
        push_str_if(&mut t, "contenttype", ctype, "application/json");
        "{\"resourceSpans\":[]}"
    } else {
        let mut parts = first.split_whitespace();
        let method = parts.next()?;
        let uri = parts.next()?;
        let ver = parts.next()?;
        if !ver.starts_with("HTTP/1.") {
            return None;
        }
        let (signal, def_uri, def_body) = match uri {
            "/v1/traces" => ("traces", "/v1/traces", "{\"resourceSpans\":[]}"),
            "/v1/metrics" => ("metrics", "/v1/metrics", "{\"resourceMetrics\":[]}"),
            "/v1/logs" => ("logs", "/v1/logs", "{\"resourceLogs\":[]}"),
            _ if ctype.starts_with("application/x-protobuf")
                || body_str.contains("resourceSpans") =>
            {
                ("traces", "/v1/traces", "{\"resourceSpans\":[]}")
            }
            _ => return None,
        };
        push_str_if(&mut t, "signal", signal, "traces");
        push_str_if(&mut t, "method", method, "POST");
        push_str_if(&mut t, "uri", uri, def_uri);
        if let Some(hosthdr) = header_value(hdrs, "Host") {
            push_str_if(&mut t, "hosthdr", hosthdr, "otel.example.test:4318");
        }
        push_str_if(&mut t, "contenttype", ctype, "application/json");
        def_body
    };
    push_str_if(&mut t, "body", body_str, default_body);
    Some(sd(Protocol::Otlp, t, residual.to_vec()))
}
