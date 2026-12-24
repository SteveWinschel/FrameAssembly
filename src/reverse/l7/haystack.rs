//! Project Haystack 4 HTTP API (`haystack`) reverse decompiler.
//!
//! Standard: Project Haystack 4 Spec (<https://project-haystack.org/doc/docHaystack/HttpApi>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::l7::{find_subslice, split_crlf_headers};
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Attempts to dissect a `haystack` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_haystack(payload: &[u8]) -> Option<ProtocolDissection> {
    let is_http = payload.starts_with(b"GET ")
        || payload.starts_with(b"POST ")
        || payload.starts_with(b"HTTP/1.");
    if !is_http
        || (find_subslice(payload, b"text/zinc").is_none()
            && find_subslice(payload, b"/haystack/").is_none())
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
    let mut t = String::from("haystack");
    if let Some(rest) = start_line.strip_prefix("HTTP/1.1 ") {
        let code = rest.split(' ').next()?.parse::<u16>().ok()?;
        push_if(&mut t, "status", code, 0);
    } else {
        let mut parts = start_line.split(' ');
        let method = parts.next()?;
        let uri = parts.next()?;
        push_str_if(&mut t, "method", method, "POST");
        if let Some(op) = uri.strip_prefix("/haystack/").filter(|s| !s.contains('/')) {
            push_str_if(&mut t, "op", op, "read");
        } else {
            push_str_if(&mut t, "uri", uri, "/haystack/read");
        }
        push_str_if(&mut t, "hosthdr", hosthdr, "bms.example.test");
    }
    let used = content_len.unwrap_or(body.len()).min(body.len());
    let zinc = core::str::from_utf8(body.get(..used)?).ok()?;
    let mut zlines = zinc.split('\n');
    if let (Some(l0), Some("filter"), Some(l2)) = (zlines.next(), zlines.next(), zlines.next())
        && let Some(hver) = l0.strip_prefix("ver:\"").and_then(|s| s.strip_suffix('"'))
        && let Some(expr) = l2.strip_prefix('"').and_then(|s| s.strip_suffix('"'))
    {
        push_str_if(&mut t, "hver", hver, "3.0");
        push_str_if(&mut t, "expr", expr, "point and temp");
    } else if !zinc.is_empty() {
        push_str_if(&mut t, "zincbody", zinc, "");
    }
    Some(sd(
        Protocol::Haystack,
        t,
        body.get(used..).unwrap_or(&[]).to_vec(),
    ))
}
