//! Grafana Loki HTTP Push/Query API (`loki`) reverse decompiler.
//!
//! Standard: Grafana Loki HTTP API Spec (<https://grafana.com/docs/loki/latest/reference/loki-http-api/>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::l7::{find_subslice, split_crlf_headers};
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Attempts to dissect a `loki` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_loki(payload: &[u8]) -> Option<ProtocolDissection> {
    let is_http = payload.starts_with(b"GET ")
        || payload.starts_with(b"POST ")
        || payload.starts_with(b"HTTP/1.");
    if !is_http || find_subslice(payload, b"/loki/api/").is_none() {
        return None;
    }
    let (hdrs, body) = split_crlf_headers(payload)?;
    let mut lines = hdrs.split("\r\n");
    let start_line = lines.next()?;
    let mut hosthdr = "";
    let mut tenantid = "";
    let mut content_len: Option<usize> = None;
    for line in lines {
        if let Some(v) = line.strip_prefix("Host: ") {
            hosthdr = v.trim();
        } else if let Some(v) = line.strip_prefix("X-Scope-OrgID: ") {
            tenantid = v.trim();
        } else if let Some(v) = line.strip_prefix("Content-Length: ") {
            content_len = v.trim().parse::<usize>().ok();
        }
    }
    let mut t = String::from("loki");
    if let Some(rest) = start_line.strip_prefix("HTTP/1.1 ") {
        let code = rest.split(' ').next()?.parse::<u16>().ok()?;
        push_if(&mut t, "status", code, 0);
        return Some(sd(Protocol::Loki, t, body.to_vec()));
    }
    let mut parts = start_line.split(' ');
    let method = parts.next()?;
    let uri = parts.next()?;
    push_str_if(&mut t, "method", method, "POST");
    push_str_if(&mut t, "uri", uri, "/loki/api/v1/push");
    push_str_if(&mut t, "hosthdr", hosthdr, "loki.example.test:3100");
    push_str_if(&mut t, "tenantid", tenantid, "");

    let used = content_len.unwrap_or(body.len()).min(body.len());
    let json = core::str::from_utf8(body.get(..used)?).ok()?;
    if let Some(si) = json.find("\"stream\":{")
        && let Some(after_s) = json.get(si + 10..)
        && let Some(s_end) = after_s.find('}')
        && let Some(vi) = json.find("\"1700000000000000000\":\"")
        && let Some(after_v) = json.get(vi + 23..)
        && let Some(v_end) = after_v.find('"')
    {
        let mut labels = String::new();
        for (idx, pair) in after_s[..s_end].split(',').enumerate() {
            if let Some((k, v)) = pair.split_once(':') {
                if idx > 0 {
                    labels.push(',');
                }
                labels.push_str(k.trim_matches('"'));
                labels.push('=');
                labels.push_str(v.trim_matches('"'));
            }
        }
        push_str_if(&mut t, "labels", &labels, "app=demo");
        push_str_if(&mut t, "logline", &after_v[..v_end], "ok");
    } else if !json.is_empty() {
        push_str_if(&mut t, "body", json, "");
    }
    Some(sd(
        Protocol::Loki,
        t,
        body.get(used..).unwrap_or(&[]).to_vec(),
    ))
}
