//! ACME Certificate Automation (`acme`) reverse decompiler.
//!
//! Standard: RFC 8555 (<https://datatracker.ietf.org/doc/html/rfc8555>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::l7::{find_subslice, split_crlf_headers};
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Default JWS request JSON body.
const DEFAULT_JWS: &str = r#"{"protected":"e30","payload":"e30","signature":"AAAA"}"#;

/// Returns `true` if `bytes` starts with an HTTP/1.x request line or status line.
fn is_http_like(bytes: &[u8]) -> bool {
    bytes.starts_with(b"GET ")
        || bytes.starts_with(b"POST ")
        || bytes.starts_with(b"HEAD ")
        || bytes.starts_with(b"HTTP/1.")
}

/// Attempts to dissect an `acme` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_acme(payload: &[u8]) -> Option<ProtocolDissection> {
    if !is_http_like(payload)
        || (find_subslice(payload, b"/acme/").is_none()
            && find_subslice(payload, b"application/jose+json").is_none())
    {
        return None;
    }
    let (hdrs, body) = split_crlf_headers(payload)?;
    let mut lines = hdrs.split("\r\n");
    let start_line = lines.next()?;
    let mut t = String::from("acme");
    let mut content_len: Option<usize> = None;
    let mut nonce = "";
    let mut hosthdr = "";

    for line in lines {
        if let Some(v) = line.strip_prefix("Host: ") {
            hosthdr = v.trim();
        } else if let Some(v) = line.strip_prefix("Replay-Nonce: ") {
            nonce = v.trim();
        } else if let Some(v) = line.strip_prefix("Content-Length: ") {
            content_len = v.trim().parse::<usize>().ok();
        }
    }

    if let Some(rest) = start_line.strip_prefix("HTTP/1.1 ") {
        let code = rest.split(' ').next()?.parse::<u16>().ok()?;
        push_if(&mut t, "status", code, 0);
    } else {
        let mut parts = start_line.split(' ');
        let method = parts.next()?;
        let path = parts.next()?;
        push_str_if(&mut t, "method", method, "POST");
        let ep = path.strip_prefix("/acme/").unwrap_or(path);
        push_str_if(&mut t, "endpoint", ep, "new-order");
        push_str_if(&mut t, "hosthdr", hosthdr, "ca.example.test");
    }
    push_str_if(&mut t, "nonce", nonce, "");

    let used = content_len.unwrap_or(body.len()).min(body.len());
    if used > 0 {
        let body_str = core::str::from_utf8(body.get(..used)?).ok()?;
        push_str_if(&mut t, "jwsbody", body_str, DEFAULT_JWS);
    }
    Some(sd(
        Protocol::Acme,
        t,
        body.get(used..).unwrap_or(&[]).to_vec(),
    ))
}
