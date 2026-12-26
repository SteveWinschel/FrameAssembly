//! Zipkin HTTP v2 JSON Spans (`zipkin`) reverse decompiler.
//!
//! Standard: Zipkin API v2 OpenAPI Spec (<https://zipkin.io/zipkin-api/>).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, push_if, push_str_if};

/// Extracts the JSON string value for `"key":"..."` in a flat Zipkin span object.
fn json_str<'a>(obj: &'a str, key: &str) -> Option<&'a str> {
    let idx = obj.find(key)?;
    let rest = obj.get(idx.checked_add(key.len())?..)?;
    let end = rest.find('"')?;
    rest.get(..end)
}

/// Attempts to dissect a `zipkin` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_zipkin(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload == crate::builders::l7::zipkin::DEFAULT_BODY {
        return Some(ProtocolDissection {
            protocol: Protocol::Zipkin,
            tokens: String::from("zipkin"),
            residual_payload: Vec::new(),
            explicit_transport: None,
        });
    }
    let sep = payload.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = core::str::from_utf8(payload.get(..sep)?).ok()?;
    let body = payload.get(sep.checked_add(4)?..)?;
    let mut lines = head.split("\r\n");
    let start_line = lines.next()?;
    let mut hosthdr = "";
    let mut is_zipkin_server = false;
    let mut content_len: Option<usize> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let val = v.trim();
            if k.eq_ignore_ascii_case("host") {
                hosthdr = val;
            } else if k.eq_ignore_ascii_case("server") && val.eq_ignore_ascii_case("Zipkin") {
                is_zipkin_server = true;
            } else if k.eq_ignore_ascii_case("content-length") {
                content_len = val.parse().ok();
            }
        }
    }
    let (used_body, residual) = match content_len {
        Some(n) if n <= body.len() => (body.get(..n)?, body.get(n..)?),
        Some(_) => return None,
        None => (body, &[][..]),
    };
    let body_str = core::str::from_utf8(used_body).ok()?;

    let mut tokens = String::from("zipkin");
    if let Some(rest) = start_line.strip_prefix("HTTP/1.1 ") {
        if !is_zipkin_server {
            return None;
        }
        let status: u16 = rest.split_whitespace().next()?.parse().ok()?;
        push_if(&mut tokens, "status", status, 0);
        push_str_if(&mut tokens, "body", body_str, "");
    } else {
        let mut parts = start_line.split_whitespace();
        let method = parts.next()?;
        let uri = parts.next()?;
        let ver = parts.next()?;
        if !ver.starts_with("HTTP/1.") || !uri.starts_with("/api/v2/spans") {
            return None;
        }
        push_str_if(&mut tokens, "method", method, "POST");
        push_str_if(&mut tokens, "uri", uri, "/api/v2/spans");
        push_str_if(&mut tokens, "hosthdr", hosthdr, "zipkin.example.test:9411");

        if body_str.starts_with("[{\"traceId\":\"") && body_str.ends_with("}]") {
            let traceid = json_str(body_str, "\"traceId\":\"").unwrap_or("");
            let spanid = json_str(body_str, "\"id\":\"").unwrap_or("");
            let parentid = json_str(body_str, "\"parentId\":\"").unwrap_or("");
            let spanname = json_str(body_str, "\"name\":\"").unwrap_or("");
            let service = json_str(body_str, "\"serviceName\":\"").unwrap_or("");
            push_str_if(&mut tokens, "traceid", traceid, "0000000000000001");
            push_str_if(&mut tokens, "spanid", spanid, "0000000000000002");
            push_str_if(&mut tokens, "parentid", parentid, "");
            push_str_if(&mut tokens, "spanname", spanname, "get");
            push_str_if(&mut tokens, "service", service, "");
        } else {
            push_str_if(&mut tokens, "body", body_str, "");
        }
    }

    Some(ProtocolDissection {
        protocol: Protocol::Zipkin,
        tokens,
        residual_payload: residual.to_vec(),
        explicit_transport: None,
    })
}
