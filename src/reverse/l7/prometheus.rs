//! Prometheus / OpenMetrics Text Exposition (`prometheus`) reverse decompiler.
//!
//! Standard: OpenMetrics 1.0 / RFC 9308-style Text Format (<https://github.com/OpenObservability/OpenMetrics/blob/main/specification/OpenMetrics.md>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, push_if, push_str_if};

/// Returns `true` if `payload` looks like a Prometheus / OpenMetrics HTTP message.
fn is_prometheus_http(payload: &[u8]) -> bool {
    let is_http = payload.starts_with(b"HTTP/")
        || payload.starts_with(b"GET ")
        || payload.starts_with(b"POST ");
    if !is_http {
        return false;
    }
    payload.windows(8).any(|w| w == b"/metrics")
        || payload.windows(11).any(|w| w == b"openmetrics")
        || payload.windows(13).any(|w| w == b"version=0.0.4")
        || payload.windows(7).any(|w| w == b"# TYPE ")
        || payload.windows(7).any(|w| w == b"# HELP ")
}

/// Parses a single canonical `# TYPE <m> <t>\n<m><labels> <val>\n# EOF\n` body.
fn parse_single_metric(body: &str) -> Option<(&str, &str, &str, &str)> {
    let mut lines = body.lines();
    let type_line = lines.next()?.strip_prefix("# TYPE ")?;
    let (metric, mtype) = type_line.split_once(' ')?;
    let sample_line = lines.next()?;
    let after_metric = sample_line.strip_prefix(metric)?;
    let (labels, val) = after_metric.split_once(' ')?;
    if lines.next()? != "# EOF" || lines.next().is_some() {
        return None;
    }
    Some((metric, mtype, labels, val))
}

/// Attempts to dissect a `prometheus` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_prometheus(payload: &[u8]) -> Option<ProtocolDissection> {
    if !is_prometheus_http(payload) {
        return None;
    }
    let sep = payload.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = core::str::from_utf8(payload.get(..sep)?).ok()?;
    let body_all = payload.get(sep + 4..)?;
    let mut lines = head.split("\r\n");
    let start = lines.next()?;

    let mut hosthdr = "node.example.test:9100";
    let mut content_len: Option<usize> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let val = v.trim();
            if k.eq_ignore_ascii_case("host") {
                hosthdr = val;
            } else if k.eq_ignore_ascii_case("content-length") {
                content_len = val.parse().ok();
            }
        }
    }
    let (body_bytes, residual) = if let Some(cl) = content_len
        && cl <= body_all.len()
    {
        (body_all.get(..cl)?, body_all.get(cl..)?)
    } else {
        (body_all, &[][..])
    };
    let body = core::str::from_utf8(body_bytes).ok()?;

    let mut tokens = String::from("prometheus");
    if start.starts_with("HTTP/") {
        let mut parts = start.split(' ');
        let _ver = parts.next()?;
        let status: u16 = parts.next()?.parse().ok()?;
        push_if(&mut tokens, "status", status, 0);
    } else {
        let mut parts = start.split(' ');
        let method = parts.next()?;
        let uri = parts.next()?;
        push_str_if(&mut tokens, "method", method, "GET");
        push_str_if(&mut tokens, "uri", uri, "/metrics");
        push_str_if(&mut tokens, "hosthdr", hosthdr, "node.example.test:9100");
    }

    if let Some((metric, mtype, labels, val)) = parse_single_metric(body) {
        push_str_if(&mut tokens, "metric", metric, "");
        push_str_if(&mut tokens, "mtype", mtype, "counter");
        push_str_if(&mut tokens, "labels", labels, "");
        push_str_if(&mut tokens, "value", val, "");
    } else {
        push_str_if(&mut tokens, "body", body, "");
    }

    Some(ProtocolDissection {
        protocol: Protocol::Prometheus,
        tokens,
        residual_payload: residual.to_vec(),
        explicit_transport: None,
    })
}
