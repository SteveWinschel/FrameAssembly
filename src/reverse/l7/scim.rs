//! SCIM 2.0 Identity Provisioning (`scim`) reverse decompiler.
//!
//! Standard: RFC 7644 (<https://datatracker.ietf.org/doc/html/rfc7644>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, push_if, push_str_if};

/// Returns `true` if `payload` looks like a SCIM 2.0 HTTP message.
fn is_scim_http(payload: &[u8]) -> bool {
    let is_http = payload.starts_with(b"HTTP/")
        || payload.starts_with(b"GET ")
        || payload.starts_with(b"POST ")
        || payload.starts_with(b"PUT ")
        || payload.starts_with(b"PATCH ")
        || payload.starts_with(b"DELETE ");
    if !is_http {
        return false;
    }
    payload.windows(21).any(|w| w == b"application/scim+json")
        || payload.windows(9).any(|w| w == b"/scim/v2/")
}

/// Attempts to dissect a `scim` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_scim(payload: &[u8]) -> Option<ProtocolDissection> {
    if !is_scim_http(payload) {
        return None;
    }
    let sep = payload.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = core::str::from_utf8(payload.get(..sep)?).ok()?;
    let body_all = payload.get(sep + 4..)?;
    let mut lines = head.split("\r\n");
    let start = lines.next()?;

    let mut hosthdr = "idp.example.test";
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

    let mut tokens = String::from("scim");
    if start.starts_with("HTTP/") {
        let mut parts = start.split(' ');
        let _ver = parts.next()?;
        let status: u16 = parts.next()?.parse().ok()?;
        push_if(&mut tokens, "status", status, 0);
        push_str_if(&mut tokens, "body", body, "");
    } else {
        let mut parts = start.split(' ');
        let method = parts.next()?;
        let uri = parts.next()?;
        let rest = uri.strip_prefix("/scim/v2/").unwrap_or(uri);
        let (path_part, query) = match rest.split_once('?') {
            Some((p, q)) => (p, q),
            None => (rest, ""),
        };
        let (resource, scimid) = match path_part.split_once('/') {
            Some((r, id)) => (r, id),
            None => (path_part, ""),
        };
        push_str_if(&mut tokens, "method", method, "GET");
        push_str_if(&mut tokens, "resource", resource, "Users");
        push_str_if(&mut tokens, "scimid", scimid, "");
        if let Some(f) = query.strip_prefix("filter=") {
            push_str_if(&mut tokens, "resfilter", f, "");
        }
        push_str_if(&mut tokens, "hosthdr", hosthdr, "idp.example.test");
        push_str_if(&mut tokens, "body", body, "");
    }

    Some(ProtocolDissection {
        protocol: Protocol::Scim,
        tokens,
        residual_payload: residual.to_vec(),
        explicit_transport: None,
    })
}
