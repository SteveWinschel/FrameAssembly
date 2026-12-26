//! RESTCONF (YANG over HTTP) (`restconf`) reverse decompiler.
//!
//! Standard: RFC 8040 (<https://datatracker.ietf.org/doc/html/rfc8040>).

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

/// Returns `true` if `media` is an RFC 8040 YANG data media type.
fn is_yang_media(media: &str) -> bool {
    let base = media.split(';').next().unwrap_or("").trim();
    base.eq_ignore_ascii_case("application/yang-data+json")
        || base.eq_ignore_ascii_case("application/yang-data+xml")
}

/// Attempts to dissect a `restconf` wire payload with strict `/restconf/` and YANG media-type guards.
pub(crate) fn dissect_restconf(payload: &[u8]) -> Option<ProtocolDissection> {
    let (hdrs, body) = split_crlf_headers(payload)?;
    let first = hdrs.lines().next()?;
    let clen = header_value(hdrs, "Content-Length").and_then(|v| v.parse::<usize>().ok());
    let (msg_body, residual) = match clen {
        Some(n) if n <= body.len() => (body.get(..n)?, body.get(n..)?),
        _ => (&[][..], body),
    };
    let mut t = String::from("restconf");
    if let Some(rest) = first.strip_prefix("HTTP/1.") {
        let ctype = header_value(hdrs, "Content-Type")?;
        if !is_yang_media(ctype) {
            return None;
        }
        let status = rest.split_whitespace().nth(1)?.parse::<u16>().ok()?;
        push_if(&mut t, "status", status, 0);
        push_str_if(&mut t, "mediatype", ctype, "application/yang-data+json");
        let (rbody, rres) = match clen {
            Some(n) if n <= body.len() => (body.get(..n)?, body.get(n..)?),
            _ => (body, &[][..]),
        };
        if !rbody.is_empty() {
            let bstr = core::str::from_utf8(rbody).ok()?;
            push_str_if(&mut t, "body", bstr, "");
        }
        return Some(sd(Protocol::Restconf, t, rres.to_vec()));
    }
    let mut parts = first.split_whitespace();
    let method = parts.next()?;
    let path = parts.next()?;
    let ver = parts.next()?;
    if !ver.starts_with("HTTP/1.")
        || !matches!(
            method,
            "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS" | "HEAD"
        )
    {
        return None;
    }
    let rest_path = path.strip_prefix("/restconf/")?;
    let (datastore, resource) = match rest_path.split_once('/') {
        Some((ds, res)) => (ds, res),
        None => (rest_path, ""),
    };
    if !matches!(datastore, "data" | "operations" | "yang-library-version") {
        return None;
    }
    push_str_if(&mut t, "method", method, "GET");
    push_str_if(&mut t, "datastore", datastore, "data");
    if datastore != "yang-library-version" {
        push_str_if(&mut t, "resource", resource, "ietf-interfaces:interfaces");
    }
    if let Some(hosthdr) = header_value(hdrs, "Host") {
        push_str_if(&mut t, "hosthdr", hosthdr, "router.example.test");
    }
    if let Some(mt) = header_value(hdrs, "Accept").or_else(|| header_value(hdrs, "Content-Type")) {
        push_str_if(&mut t, "mediatype", mt, "application/yang-data+json");
    }
    if !msg_body.is_empty() {
        let bstr = core::str::from_utf8(msg_body).ok()?;
        push_str_if(&mut t, "body", bstr, "");
    }
    Some(sd(Protocol::Restconf, t, residual.to_vec()))
}
