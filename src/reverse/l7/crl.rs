//! X.509 Certificate Revocation List (HTTP CRL) (`crl`) reverse decompiler.
//!
//! Standard: RFC 5280 §5 (<https://datatracker.ietf.org/doc/html/rfc5280>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::push_bytes_if;
use crate::reverse::l7::{find_subslice, split_crlf_headers};
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Attempts to dissect a `crl` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_crl(payload: &[u8]) -> Option<ProtocolDissection> {
    let is_http = payload.starts_with(b"GET ") || payload.starts_with(b"HTTP/1.");
    if !is_http
        || (find_subslice(payload, b"application/pkix-crl").is_none()
            && find_subslice(payload, b".crl").is_none())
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
    let mut t = String::from("crl");
    let mut used = 0usize;
    if let Some(rest) = start_line.strip_prefix("HTTP/1.1 ") {
        let code = rest.split(' ').next()?.parse::<u16>().ok()?;
        push_if(&mut t, "status", code, 0);
        used = content_len.unwrap_or(body.len()).min(body.len());
        push_bytes_if(&mut t, "crlder", body.get(..used)?, &[]);
    } else {
        let mut parts = start_line.split(' ');
        let method = parts.next()?;
        let uri = parts.next()?;
        push_str_if(&mut t, "method", method, "GET");
        push_str_if(&mut t, "uri", uri, "/ca/root.crl");
        push_str_if(&mut t, "hosthdr", hosthdr, "crl.example.test");
    }
    Some(sd(
        Protocol::Crl,
        t,
        body.get(used..).unwrap_or(&[]).to_vec(),
    ))
}
