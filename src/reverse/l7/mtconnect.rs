//! MTConnect Manufacturing Telemetry (`mtconnect`) reverse decompiler.
//!
//! Standard: MTConnect Standard v2.x (<https://www.mtconnect.org/specifications>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, push_if, push_str_if};

/// Returns `true` if `payload` begins with an HTTP request or response start line.
fn is_http_like(payload: &[u8]) -> bool {
    payload.starts_with(b"HTTP/")
        || payload.starts_with(b"GET ")
        || payload.starts_with(b"POST ")
        || payload.starts_with(b"PUT ")
        || payload.starts_with(b"DELETE ")
        || payload.starts_with(b"HEAD ")
        || payload.starts_with(b"OPTIONS ")
        || payload.starts_with(b"PATCH ")
}

/// Attempts to dissect a `mtconnect` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_mtconnect(payload: &[u8]) -> Option<ProtocolDissection> {
    if !is_http_like(payload) {
        return None;
    }
    let sep = payload.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = core::str::from_utf8(payload.get(..sep)?).ok()?;
    let body_all = payload.get(sep + 4..)?;
    let mut lines = head.split("\r\n");
    let start = lines.next()?;

    let mut hosthdr = "cnc.example.test";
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

    let mut tokens = String::from("mtconnect");
    if start.starts_with("HTTP/") {
        let mut parts = start.split(' ');
        let _ver = parts.next()?;
        let status: u16 = parts.next()?.parse().ok()?;
        push_if(&mut tokens, "status", status, 0);
        push_str_if(&mut tokens, "body", body, "");
    } else {
        let mut parts = start.split(' ');
        let method = parts.next()?;
        let raw_target = parts.next()?;
        let target = raw_target.strip_prefix('/').unwrap_or(raw_target);
        let (endpoint, query) = match target.split_once('?') {
            Some((ep, q)) => (ep, q),
            None => (target, ""),
        };
        push_str_if(&mut tokens, "method", method, "GET");
        push_str_if(&mut tokens, "endpoint", endpoint, "current");
        if !query.is_empty() {
            for kv in query.split('&') {
                if let Some((k, v)) = kv.split_once('=') {
                    match k {
                        "path" => push_str_if(&mut tokens, "path", v, ""),
                        "from" => {
                            let n: u64 = v.parse().ok()?;
                            push_if(&mut tokens, "fromseq", n, 0);
                        }
                        "count" => {
                            let n: u32 = v.parse().ok()?;
                            push_if(&mut tokens, "count", n, 0);
                        }
                        _ => {}
                    }
                }
            }
        }
        push_str_if(&mut tokens, "hosthdr", hosthdr, "cnc.example.test");
        push_str_if(&mut tokens, "body", body, "");
    }

    Some(ProtocolDissection {
        protocol: Protocol::Mtconnect,
        tokens,
        residual_payload: residual.to_vec(),
        explicit_transport: None,
    })
}
