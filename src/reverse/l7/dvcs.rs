//! Data Validation & Certification Server (DVCS) (`dvcs`) reverse decompiler.
//!
//! Standard: RFC 3029 (<https://datatracker.ietf.org/doc/html/rfc3029>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::push_bytes_if;
use crate::reverse::l7::{find_subslice, split_crlf_headers};
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Attempts to dissect a `dvcs` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_dvcs(payload: &[u8]) -> Option<ProtocolDissection> {
    let is_http = payload.starts_with(b"POST ") || payload.starts_with(b"HTTP/1.");
    if !is_http || find_subslice(payload, b"application/dvcs").is_none() {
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
    let mut t = String::from("dvcs");
    if let Some(rest) = start_line.strip_prefix("HTTP/1.1 ") {
        let code = rest.split(' ').next()?.parse::<u16>().ok()?;
        push_if(&mut t, "status", code, 0);
    } else {
        let mut parts = start_line.split(' ');
        let method = parts.next()?;
        let uri = parts.next()?;
        push_str_if(&mut t, "method", method, "POST");
        push_str_if(&mut t, "uri", uri, "/dvcs");
        push_str_if(&mut t, "hosthdr", hosthdr, "dvcs.example.test");
    }
    let used = content_len.unwrap_or(body.len()).min(body.len());
    push_bytes_if(
        &mut t,
        "reqder",
        body.get(..used)?,
        crate::builders::l7::dvcs::DEFAULT_DER,
    );
    Some(sd(
        Protocol::Dvcs,
        t,
        body.get(used..).unwrap_or(&[]).to_vec(),
    ))
}
