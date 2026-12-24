//! Enrollment over Secure Transport (EST) (`est`) reverse decompiler.
//!
//! Standard: RFC 7030 (<https://datatracker.ietf.org/doc/html/rfc7030>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::l7::{find_subslice, split_crlf_headers};
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Attempts to dissect an `est` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_est(payload: &[u8]) -> Option<ProtocolDissection> {
    let is_http = payload.starts_with(b"GET ")
        || payload.starts_with(b"POST ")
        || payload.starts_with(b"HTTP/1.");
    if !is_http || find_subslice(payload, b"/.well-known/est/").is_none() {
        return None;
    }
    let (hdrs, body) = split_crlf_headers(payload)?;
    let mut lines = hdrs.split("\r\n");
    let start_line = lines.next()?;
    let mut hosthdr = "";
    let mut ctype = "";
    let mut content_len: Option<usize> = None;
    for line in lines {
        if let Some(v) = line.strip_prefix("Host: ") {
            hosthdr = v.trim();
        } else if let Some(v) = line.strip_prefix("Content-Type: ") {
            ctype = v.trim();
        } else if let Some(v) = line.strip_prefix("Content-Length: ") {
            content_len = v.trim().parse::<usize>().ok();
        }
    }
    let mut t = String::from("est");
    if let Some(rest) = start_line.strip_prefix("HTTP/1.1 ") {
        let code = rest.split(' ').next()?.parse::<u16>().ok()?;
        push_if(&mut t, "status", code, 0);
    } else {
        let mut parts = start_line.split(' ');
        let method = parts.next()?;
        let uri = parts.next()?;
        let after = uri.strip_prefix("/.well-known/est/")?;
        push_str_if(&mut t, "method", method, "GET");
        if let Some((label, op)) = after.split_once('/') {
            push_str_if(&mut t, "label", label, "");
            push_str_if(&mut t, "op", op, "cacerts");
        } else {
            push_str_if(&mut t, "op", after, "cacerts");
        }
        push_str_if(&mut t, "hosthdr", hosthdr, "est.example.test");
    }
    push_str_if(&mut t, "contenttype", ctype, "");
    let used = content_len.unwrap_or(body.len()).min(body.len());
    if used > 0 {
        let bstr = core::str::from_utf8(body.get(..used)?).ok()?;
        push_str_if(&mut t, "body", bstr, "");
    }
    Some(sd(
        Protocol::Est,
        t,
        body.get(used..).unwrap_or(&[]).to_vec(),
    ))
}
