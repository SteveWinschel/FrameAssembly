//! JSON Meta Application Protocol (JMAP) (`jmap`) reverse decompiler.
//!
//! Standard: RFC 8620 (<https://datatracker.ietf.org/doc/html/rfc8620>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::l7::{find_subslice, split_crlf_headers};
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Extracts a slice between `start_key` and `end_delim`.
fn between<'a>(s: &'a str, start_key: &str, end_delim: &str) -> Option<&'a str> {
    let i = s.find(start_key)?;
    let r = s.get(i + start_key.len()..)?;
    r.get(..r.find(end_delim)?)
}

/// Attempts to dissect a `jmap` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_jmap(payload: &[u8]) -> Option<ProtocolDissection> {
    let is_http = payload.starts_with(b"GET ")
        || payload.starts_with(b"POST ")
        || payload.starts_with(b"HTTP/1.");
    if !is_http
        || (find_subslice(payload, b"/.well-known/jmap").is_none()
            && find_subslice(payload, b"methodCalls").is_none())
    {
        return None;
    }
    let (hdrs, body) = split_crlf_headers(payload)?;
    let mut lines = hdrs.split("\r\n");
    let start_line = lines.next()?;
    let mut hosthdr = "";
    let mut content_len: Option<usize> = None;
    for line in lines {
        if let Some(v) = line.strip_prefix("Host: ") {
            hosthdr = v.trim();
        } else if let Some(v) = line.strip_prefix("Content-Length: ") {
            content_len = v.trim().parse::<usize>().ok();
        }
    }
    let mut t = String::from("jmap");
    if let Some(rest) = start_line.strip_prefix("HTTP/1.1 ") {
        let code = rest.split(' ').next()?.parse::<u16>().ok()?;
        push_if(&mut t, "status", code, 0);
    } else {
        let mut parts = start_line.split(' ');
        let method = parts.next()?;
        let uri = parts.next()?;
        push_str_if(&mut t, "method", method, "POST");
        push_str_if(&mut t, "uri", uri, "/jmap/");
        push_str_if(&mut t, "hosthdr", hosthdr, "jmap.example.test");
    }
    let used = content_len.unwrap_or(body.len()).min(body.len());
    let json = core::str::from_utf8(body.get(..used)?).ok()?;
    if let (Some(using), Some(callname), Some(callid)) = (
        between(json, "\"using\":[\"", "\""),
        between(json, "\"methodCalls\":[[\"", "\""),
        between(json, "{},\"", "\""),
    ) {
        push_str_if(&mut t, "using", using, "urn:ietf:params:jmap:core");
        push_str_if(&mut t, "callname", callname, "Core/echo");
        push_str_if(&mut t, "callid", callid, "c1");
    } else if !json.is_empty() {
        push_str_if(&mut t, "body", json, "");
    }
    Some(sd(
        Protocol::Jmap,
        t,
        body.get(used..).unwrap_or(&[]).to_vec(),
    ))
}
