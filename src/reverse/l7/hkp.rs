//! OpenPGP HTTP Keyserver Protocol (HKP) (`hkp`) reverse decompiler.
//!
//! Standard: draft-shaw-openpgp-hkp-00 (<https://datatracker.ietf.org/doc/html/draft-shaw-openpgp-hkp-00>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::push_bool_if;
use crate::reverse::l7::split_crlf_headers;
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Attempts to dissect an `hkp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_hkp(payload: &[u8]) -> Option<ProtocolDissection> {
    let (hdrs, body) = split_crlf_headers(payload)?;
    let mut lines = hdrs.split("\r\n");
    let start_line = lines.next()?;
    if !start_line.starts_with("HTTP/1.") {
        let mut parts = start_line.split(' ');
        let method = parts.next()?;
        let uri = parts.next()?;
        let ver = parts.next()?;
        if method.is_empty()
            || !method
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            || !uri.starts_with("/pks/")
            || !ver.starts_with("HTTP/1.")
        {
            return None;
        }
    }
    let mut hosthdr = "";
    let mut content_len: Option<usize> = None;
    for line in lines {
        if let Some(v) = line.strip_prefix("Host: ") {
            hosthdr = v.trim();
        } else if let Some(v) = line.strip_prefix("Content-Length: ") {
            content_len = v.trim().parse::<usize>().ok();
        }
    }
    let mut t = String::from("hkp");
    if let Some(rest) = start_line.strip_prefix("HTTP/1.1 ") {
        let code = rest.split(' ').next()?.parse::<u16>().ok()?;
        push_if(&mut t, "status", code, 0);
    } else {
        let mut parts = start_line.split(' ');
        let method = parts.next()?;
        let uri = parts.next()?;
        push_str_if(&mut t, "method", method, "GET");
        if uri == "/pks/add" {
            push_str_if(&mut t, "op", "add", "get");
        } else if let Some(query) = uri.strip_prefix("/pks/lookup?") {
            for kv in query.split('&') {
                if let Some(v) = kv.strip_prefix("op=") {
                    push_str_if(&mut t, "op", v, "get");
                } else if let Some(v) = kv.strip_prefix("search=") {
                    push_str_if(&mut t, "search", v, "0x0123456789ABCDEF");
                } else if let Some(v) = kv.strip_prefix("options=") {
                    push_str_if(&mut t, "options", v, "");
                } else if kv == "fingerprint=on" {
                    push_bool_if(&mut t, "fingerprint", true, false);
                }
            }
        }
        push_str_if(&mut t, "hosthdr", hosthdr, "keys.example.test");
    }
    let used = content_len.unwrap_or(body.len()).min(body.len());
    if used > 0 {
        let kt = core::str::from_utf8(body.get(..used)?).ok()?;
        push_str_if(&mut t, "keytext", kt, "");
    }
    Some(sd(
        Protocol::Hkp,
        t,
        body.get(used..).unwrap_or(&[]).to_vec(),
    ))
}
