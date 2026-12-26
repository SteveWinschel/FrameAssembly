//! Oblivious DNS over HTTPS (ODoH) (`odoh`) reverse decompiler.
//!
//! Standard: RFC 9230 (<https://datatracker.ietf.org/doc/html/rfc9230>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::builders::l7::odoh::{DEFAULT_ENCRYPTED, DEFAULT_KEYID};
use crate::reverse::carriers::{c_be_u16, push_bytes_if};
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

/// Attempts to dissect a `odoh` wire payload with strict RFC 9230 media-type and framing guards.
pub(crate) fn dissect_odoh(payload: &[u8]) -> Option<ProtocolDissection> {
    let (hdrs, body) = split_crlf_headers(payload)?;
    let ctype = header_value(hdrs, "Content-Type")?;
    if !ctype
        .split(';')
        .next()?
        .trim()
        .eq_ignore_ascii_case("application/oblivious-dns-message")
    {
        return None;
    }
    let clen = header_value(hdrs, "Content-Length").and_then(|v| v.parse::<usize>().ok());
    let (msg, residual) = match clen {
        Some(n) if n <= body.len() => (body.get(..n)?, body.get(n..)?),
        _ => (body, &[][..]),
    };
    if msg.len() < 5 {
        return None;
    }
    let msgtype = *msg.first()?;
    if msgtype != 1 && msgtype != 2 {
        return None;
    }
    let key_len = usize::from(c_be_u16(msg, 1)?);
    let key_end = 3usize.checked_add(key_len)?;
    let keyid = msg.get(3..key_end)?;
    let enc_len = usize::from(c_be_u16(msg, key_end)?);
    let enc_start = key_end.checked_add(2)?;
    let enc_end = enc_start.checked_add(enc_len)?;
    if enc_end != msg.len() {
        return None;
    }
    let encrypted = msg.get(enc_start..enc_end)?;
    let first = hdrs.lines().next()?;
    let mut t = String::from("odoh");
    let default_mt = if let Some(rest) = first.strip_prefix("HTTP/1.") {
        let status = rest.split_whitespace().nth(1)?.parse::<u16>().ok()?;
        push_if(&mut t, "status", status, 0);
        2u8
    } else {
        let mut parts = first.split_whitespace();
        let method = parts.next()?;
        let uri = parts.next()?;
        let ver = parts.next()?;
        if !ver.starts_with("HTTP/1.") {
            return None;
        }
        push_str_if(&mut t, "method", method, "POST");
        push_str_if(&mut t, "uri", uri, "/dns-query");
        if let Some(hosthdr) = header_value(hdrs, "Host") {
            push_str_if(&mut t, "hosthdr", hosthdr, "odoh.example.test");
        }
        1u8
    };
    push_if(&mut t, "msgtype", msgtype, default_mt);
    push_bytes_if(&mut t, "keyid", keyid, &DEFAULT_KEYID);
    push_bytes_if(&mut t, "encrypted", encrypted, &DEFAULT_ENCRYPTED);
    Some(sd(Protocol::Odoh, t, residual.to_vec()))
}
