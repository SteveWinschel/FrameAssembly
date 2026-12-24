//! IEEE 2030.5 (Smart Energy Profile 2.0) (`ieee20305`) reverse decompiler.
//!
//! Standard: IEEE Std 2030.5-2018 (<https://standards.ieee.org/ieee/2030.5/5897/>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::l7::{find_subslice, split_crlf_headers};
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Attempts to dissect an `ieee20305` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ieee20305(payload: &[u8]) -> Option<ProtocolDissection> {
    let is_http = payload.starts_with(b"GET ")
        || payload.starts_with(b"POST ")
        || payload.starts_with(b"PUT ")
        || payload.starts_with(b"DELETE ")
        || payload.starts_with(b"HTTP/1.");
    if !is_http
        || (find_subslice(payload, b"application/sep+xml").is_none()
            && find_subslice(payload, b"/dcap").is_none())
    {
        return None;
    }
    let (hdrs, body) = split_crlf_headers(payload)?;
    let mut lines = hdrs.split("\r\n");
    let start_line = lines.next()?;
    let mut hosthdr = "";
    let mut mtype = "";
    let mut content_len: Option<usize> = None;
    for line in lines {
        if let Some(v) = line.strip_prefix("Host: ") {
            hosthdr = v.trim();
        } else if let Some(v) = line
            .strip_prefix("Accept: ")
            .or_else(|| line.strip_prefix("Content-Type: "))
        {
            mtype = v.trim();
        } else if let Some(v) = line.strip_prefix("Content-Length: ") {
            content_len = v.trim().parse::<usize>().ok();
        }
    }
    let mut t = String::from("ieee20305");
    if let Some(rest) = start_line.strip_prefix("HTTP/1.1 ") {
        let code = rest.split(' ').next()?.parse::<u16>().ok()?;
        push_if(&mut t, "status", code, 0);
    } else {
        let mut parts = start_line.split(' ');
        let method = parts.next()?;
        let uri = parts.next()?;
        push_str_if(&mut t, "method", method, "GET");
        push_str_if(&mut t, "uri", uri, "/dcap");
        push_str_if(&mut t, "hosthdr", hosthdr, "der.example.test");
    }
    if !mtype.is_empty() {
        push_str_if(&mut t, "mediatype", mtype, "application/sep+xml");
    }
    let used = content_len.unwrap_or(body.len()).min(body.len());
    if used > 0 {
        let bstr = core::str::from_utf8(body.get(..used)?).ok()?;
        push_str_if(&mut t, "body", bstr, "");
    }
    Some(sd(
        Protocol::Ieee20305,
        t,
        body.get(used..).unwrap_or(&[]).to_vec(),
    ))
}
