//! NTRIP v1/v2 GNSS Corrections (`ntrip`) reverse decompiler.
//!
//! Standard: RTCM 10410.1 NTRIP v2 (<https://igs.bkg.bund.de/root_ftp/NTRIP/documentation/NtripDocumentation.pdf>).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::push_bytes_if;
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

/// Attempts to dissect a `ntrip` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ntrip(payload: &[u8]) -> Option<ProtocolDissection> {
    let (hdrs, body) = split_crlf_headers(payload)?;
    let first = hdrs.lines().next()?;
    let mut t = String::from("ntrip");
    if let Some(rest) = first.strip_prefix("SOURCE ") {
        let mount = rest.trim().trim_start_matches('/');
        push_str_if(&mut t, "method", "SOURCE", "GET");
        push_str_if(&mut t, "mountpoint", mount, "RTCM3");
        if let Some(ua) = header_value(hdrs, "Source-Agent") {
            push_str_if(&mut t, "useragent", ua, "NTRIP client/2.0");
        }
        push_bytes_if(&mut t, "body", body, &[]);
        return Some(sd(Protocol::Ntrip, t, Vec::new()));
    }
    if let Some(rest) = first.strip_prefix("HTTP/1.") {
        let ntripver = header_value(hdrs, "Ntrip-Version")?;
        let status_str = rest.split_whitespace().nth(1)?;
        let status = status_str.parse::<u16>().ok()?;
        let clen = header_value(hdrs, "Content-Length").and_then(|v| v.parse::<usize>().ok());
        let (msg_body, residual) = match clen {
            Some(n) if n <= body.len() => (body.get(..n)?, body.get(n..)?),
            _ => (body, &[][..]),
        };
        push_if(&mut t, "status", status, 0);
        push_str_if(&mut t, "ntripver", ntripver, "Ntrip/2.0");
        push_bytes_if(&mut t, "body", msg_body, &[]);
        return Some(sd(Protocol::Ntrip, t, residual.to_vec()));
    }
    let ntripver = header_value(hdrs, "Ntrip-Version");
    let ua = header_value(hdrs, "User-Agent");
    if ntripver.is_none() && !ua.is_some_and(|u| u.starts_with("NTRIP")) {
        return None;
    }
    let mut parts = first.split_whitespace();
    let method = parts.next()?;
    let path = parts.next()?;
    let ver = parts.next()?;
    if !ver.starts_with("HTTP/1.") {
        return None;
    }
    let mount = path.trim_start_matches('/');
    push_str_if(&mut t, "method", method, "GET");
    push_str_if(&mut t, "mountpoint", mount, "RTCM3");
    if let Some(h) = header_value(hdrs, "Host") {
        push_str_if(&mut t, "hosthdr", h, "caster.example.test:2101");
    }
    if let Some(u) = ua {
        push_str_if(&mut t, "useragent", u, "NTRIP client/2.0");
    }
    if let Some(nv) = ntripver {
        push_str_if(&mut t, "ntripver", nv, "Ntrip/2.0");
    }
    let clen = header_value(hdrs, "Content-Length").and_then(|v| v.parse::<usize>().ok());
    let (msg_body, residual) = match clen {
        Some(n) if n <= body.len() => (body.get(..n)?, body.get(n..)?),
        _ => (&[][..], body),
    };
    push_bytes_if(&mut t, "body", msg_body, &[]);
    Some(sd(Protocol::Ntrip, t, residual.to_vec()))
}
