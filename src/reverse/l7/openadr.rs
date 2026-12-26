//! OpenADR 2.0b / 3.0 (`openadr`) reverse decompiler.
//!
//! Standard: OpenADR 2.0b Profile Spec (<https://www.openadr.org/specification>).

use alloc::string::String;
use core::fmt::Write as _;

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

/// Extracts the inner text of `<tag>...</tag>` from an OpenADR XML payload.
fn xml_tag<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let mut open = String::with_capacity(tag.len() + 2);
    open.push('<');
    open.push_str(tag);
    open.push('>');
    let mut close = String::with_capacity(tag.len() + 3);
    close.push_str("</");
    close.push_str(tag);
    close.push('>');
    let s = xml.find(open.as_str())?.checked_add(open.len())?;
    let e = xml.get(s..)?.find(close.as_str())?.checked_add(s)?;
    xml.get(s..e)
}

/// Attempts to dissect a `openadr` wire payload with strict `/OpenADR2/`, `/openadr3/`, and `<oadrPayload` guards.
pub(crate) fn dissect_openadr(payload: &[u8]) -> Option<ProtocolDissection> {
    let (hdrs, body) = split_crlf_headers(payload)?;
    let first = hdrs.lines().next()?;
    let clen = header_value(hdrs, "Content-Length").and_then(|v| v.parse::<usize>().ok());
    let (msg_body, residual) = match clen {
        Some(n) if n <= body.len() => (body.get(..n)?, body.get(n..)?),
        _ => (body, &[][..]),
    };
    let body_str = core::str::from_utf8(msg_body).ok()?;
    let ctype = header_value(hdrs, "Content-Type")
        .and_then(|v| v.split(';').next())
        .map(str::trim)
        .unwrap_or("");
    let is_xml_oadr = (ctype.eq_ignore_ascii_case("application/xml")
        || ctype.eq_ignore_ascii_case("text/xml"))
        && body_str.contains("<oadrPayload");
    let is_json_oadr =
        ctype.eq_ignore_ascii_case("application/json") && body_str.starts_with("{\"oadrMsg\":");

    let mut t = String::from("openadr");
    let mut is_v3 = is_json_oadr;
    if let Some(rest) = first.strip_prefix("HTTP/1.") {
        if !is_xml_oadr && !is_json_oadr {
            return None;
        }
        let status = rest.split_whitespace().nth(1)?.parse::<u16>().ok()?;
        push_if(&mut t, "status", status, 0);
        if is_v3 {
            push_str_if(&mut t, "version", "3.0", "2.0b");
        }
    } else {
        let mut parts = first.split_whitespace();
        let method = parts.next()?;
        let uri = parts.next()?;
        let ver = parts.next()?;
        if !ver.starts_with("HTTP/1.") || !matches!(method, "GET" | "POST" | "PUT" | "DELETE") {
            return None;
        }
        let path_v2 = uri.starts_with("/OpenADR2/");
        let path_v3 = uri.starts_with("/openadr3/");
        if !path_v2 && !path_v3 {
            return None;
        }
        if path_v3 {
            is_v3 = true;
            push_str_if(&mut t, "version", "3.0", "2.0b");
        } else if uri.contains("/2.0a/") {
            push_str_if(&mut t, "version", "2.0a", "2.0b");
        }
        push_str_if(&mut t, "method", method, "POST");
        let default_uri = if is_v3 {
            "/openadr3/events"
        } else {
            "/OpenADR2/Simple/2.0b/EiEvent"
        };
        push_str_if(&mut t, "uri", uri, default_uri);
        if let Some(hosthdr) = header_value(hdrs, "Host") {
            push_str_if(&mut t, "hosthdr", hosthdr, "vtn.example.test");
        }
    }
    if is_xml_oadr
        && let Some(inner) = body_str
            .strip_prefix("<oadrPayload><")
            .and_then(|r| r.strip_suffix("</oadrPayload>"))
        && let Some((oadrmsg, after)) = inner.split_once('>')
        && let Some(reqid) = xml_tag(after, "requestID")
        && let Some(venid) = xml_tag(after, "venID")
    {
        let mut expected = String::new();
        let _ = write!(
            expected,
            "<oadrPayload><{oadrmsg}><requestID>{reqid}</requestID><venID>{venid}</venID>"
        );
        let vtnid = xml_tag(after, "vtnID");
        let eventid = xml_tag(after, "eventID");
        if let Some(v) = vtnid {
            let _ = write!(expected, "<vtnID>{v}</vtnID>");
        }
        if let Some(e) = eventid {
            let _ = write!(expected, "<eventID>{e}</eventID>");
        }
        let _ = write!(expected, "</{oadrmsg}></oadrPayload>");
        if expected == body_str {
            push_str_if(&mut t, "oadrmsg", oadrmsg, "oadrRequestEvent");
            push_str_if(&mut t, "reqid", reqid, "1");
            push_str_if(&mut t, "venid", venid, "ven01");
            if let Some(v) = vtnid {
                push_str_if(&mut t, "vtnid", v, "");
            }
            if let Some(e) = eventid {
                push_str_if(&mut t, "eventid", e, "");
            }
            return Some(sd(Protocol::Openadr, t, residual.to_vec()));
        }
    }
    if !body_str.is_empty() {
        push_str_if(&mut t, "body", body_str, "");
    }
    Some(sd(Protocol::Openadr, t, residual.to_vec()))
}
