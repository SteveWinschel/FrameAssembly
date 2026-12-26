//! Open Charge Point Interface (OCPI 2.2.1) (`ocpi`) reverse decompiler.
//!
//! Standard: EVRoaming Foundation OCPI 2.2.1 (<https://github.com/ocpi/ocpi/tree/release-2.2.1-bugfixes>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::builders::l7::ocpi::DEFAULT_RESPONSE_BODY;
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

/// Attempts to dissect a `ocpi` wire payload with strict `/ocpi/` and JSON-envelope port-80 guards.
pub(crate) fn dissect_ocpi(payload: &[u8]) -> Option<ProtocolDissection> {
    let (hdrs, body) = split_crlf_headers(payload)?;
    let first = hdrs.lines().next()?;
    let mut t = String::from("ocpi");
    if let Some(rest) = first.strip_prefix("HTTP/1.") {
        let ctype = header_value(hdrs, "Content-Type")?;
        if !ctype
            .split(';')
            .next()?
            .trim()
            .eq_ignore_ascii_case("application/json")
        {
            return None;
        }
        let clen = header_value(hdrs, "Content-Length").and_then(|v| v.parse::<usize>().ok());
        let (msg_body, residual) = match clen {
            Some(n) if n <= body.len() => (body.get(..n)?, body.get(n..)?),
            _ => (body, &[][..]),
        };
        let body_str = core::str::from_utf8(msg_body).ok()?;
        if !body_str.contains("\"status_code\":") {
            return None;
        }
        let status = rest.split_whitespace().nth(1)?.parse::<u16>().ok()?;
        push_if(&mut t, "status", status, 0);
        if let Some(reqid) = header_value(hdrs, "X-Request-ID") {
            push_str_if(&mut t, "reqid", reqid, "1");
        }
        push_str_if(&mut t, "body", body_str, DEFAULT_RESPONSE_BODY);
        return Some(sd(Protocol::Ocpi, t, residual.to_vec()));
    }
    let mut parts = first.split_whitespace();
    let method = parts.next()?;
    let path = parts.next()?;
    let ver = parts.next()?;
    if !ver.starts_with("HTTP/1.") || !matches!(method, "GET" | "POST" | "PUT" | "PATCH" | "DELETE")
    {
        return None;
    }
    let rest_path = path.strip_prefix("/ocpi/")?;
    let mut segs = rest_path.split('/');
    let ocpiversion = segs.next()?;
    let module = segs.next()?;
    if ocpiversion.is_empty() || module.is_empty() {
        return None;
    }
    push_str_if(&mut t, "method", method, "GET");
    push_str_if(&mut t, "ocpiversion", ocpiversion, "2.2.1");
    push_str_if(&mut t, "module", module, "locations");
    if let Some(country) = segs.next()
        && !country.is_empty()
    {
        push_str_if(&mut t, "country", country, "");
        if let Some(partyid) = segs.next()
            && !partyid.is_empty()
        {
            push_str_if(&mut t, "partyid", partyid, "");
        }
    }
    if let Some(hosthdr) = header_value(hdrs, "Host") {
        push_str_if(&mut t, "hosthdr", hosthdr, "cpo.example.test");
    }
    if let Some(auth) = header_value(hdrs, "Authorization")
        && let Some(tok) = auth.strip_prefix("Token ")
    {
        push_str_if(&mut t, "token", tok.trim(), "exampletoken");
    }
    if let Some(reqid) = header_value(hdrs, "X-Request-ID") {
        push_str_if(&mut t, "reqid", reqid, "1");
    }
    let clen = header_value(hdrs, "Content-Length").and_then(|v| v.parse::<usize>().ok());
    let (msg_body, residual) = match clen {
        Some(n) if n <= body.len() => (body.get(..n)?, body.get(n..)?),
        _ => (&[][..], body),
    };
    if !msg_body.is_empty() {
        let body_str = core::str::from_utf8(msg_body).ok()?;
        push_str_if(&mut t, "body", body_str, "");
    }
    Some(sd(Protocol::Ocpi, t, residual.to_vec()))
}
