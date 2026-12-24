//! Grafana Loki HTTP Push/Query API (`loki`) Layer 7 wire payload builder.
//!
//! Standard: Grafana Loki HTTP API Spec (<https://grafana.com/docs/loki/latest/reference/loki-http-api/>).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::LokiSpec;
use crate::builders::WireContext;

/// Formats `k=v,k2=v2` labels into a JSON object body.
fn labels_to_json(labels: &str) -> String {
    let mut out = String::from("{");
    for (idx, pair) in labels.split(',').enumerate() {
        if let Some((k, v)) = pair.split_once('=') {
            if idx > 0 {
                out.push(',');
            }
            let _ = write!(out, "\"{k}\":\"{v}\"");
        }
    }
    out.push('}');
    out
}

/// Builds a `loki` wire payload from `spec` and `payload_bytes`.
pub fn build_loki_payload(
    _ctx: &WireContext<'_>,
    spec: &LokiSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let status = spec.status.unwrap_or(0);
    let json = match spec.body {
        Some(raw) if !raw.is_empty() => {
            crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw))
        }
        _ => alloc::format!(
            "{{\"streams\":[{{\"stream\":{},\"values\":[[\"1700000000000000000\",\"{}\"]]}}]}}",
            labels_to_json(spec.labels.unwrap_or("app=demo")),
            spec.logline.unwrap_or("ok"),
        ),
    };
    let mut head = String::new();
    if status != 0 {
        let _ = write!(
            head,
            "HTTP/1.1 {status} No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
    } else {
        let method = spec.method.unwrap_or("POST");
        let uri = spec.uri.unwrap_or("/loki/api/v1/push");
        let host = spec.hosthdr.unwrap_or("loki.example.test:3100");
        let _ = write!(head, "{method} {uri} HTTP/1.1\r\nHost: {host}\r\n");
        if let Some(tid) = spec.tenantid
            && !tid.is_empty()
        {
            let _ = write!(head, "X-Scope-OrgID: {tid}\r\n");
        }
        let _ = write!(
            head,
            "Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            json.len()
        );
    }
    let mut out = Vec::with_capacity(head.len() + json.len() + payload_bytes.len());
    out.extend_from_slice(head.as_bytes());
    if status == 0 {
        out.extend_from_slice(json.as_bytes());
    }
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
