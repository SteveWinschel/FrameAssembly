//! RFC 9298 / RFC 9484 / RFC 9297 MASQUE (`masque`) reverse decompiler.

use alloc::string::String;

use crate::ast::{Protocol, TransportProto};
use crate::reverse::l7::split_crlf_headers;
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd, sd_tp};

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

/// Dissects MASQUE HTTP `CONNECT /.well-known/masque/` requests over TCP.
pub(crate) fn dissect_masque_tcp(payload: &[u8]) -> Option<ProtocolDissection> {
    if !payload.starts_with(b"CONNECT /.well-known/masque/") {
        return None;
    }
    let (hdrs, body) = split_crlf_headers(payload)?;
    if header_value(hdrs, "Capsule-Protocol") != Some("?1") {
        return None;
    }
    let first = hdrs.lines().next()?;
    let path = first
        .strip_prefix("CONNECT /.well-known/masque/")?
        .split(' ')
        .next()?;
    let mut parts = path.split('/');
    let mode = parts.next()?;
    if mode != "udp" && mode != "ip" {
        return None;
    }
    let target = parts.next()?;
    let targetport = parts.next()?.parse::<u16>().ok()?;
    let hosthdr = header_value(hdrs, "Host").unwrap_or("proxy.example");
    let mut t = String::from("masque");
    push_str_if(&mut t, "mode", mode, "udp");
    push_str_if(&mut t, "target", target, "192.0.2.1");
    push_if(&mut t, "targetport", targetport, 443);
    push_str_if(&mut t, "hosthdr", hosthdr, "proxy.example");
    Some(sd(Protocol::Masque, t, body.to_vec()))
}

/// Dissects MASQUE RFC 9297 HTTP Datagram capsules over UDP while rejecting QUIC and gQUIC headers.
pub(crate) fn dissect_masque_udp(payload: &[u8]) -> Option<ProtocolDissection> {
    let b0 = *payload.first()?;
    if payload.len() < 2
        || ((b0 & 0x80) != 0 && payload.len() >= 18)
        || ((b0 & 0xFC) == 0x40 && payload.len() >= 6)
        || payload.get(7..9) == Some(b"Q0")
        || payload.get(9..11) == Some(b"Q0")
    {
        return None;
    }
    let (ctx_id, used) = super::bhttp::read_varint(payload)?;
    let capsule = *payload.get(used)?;
    let rest_start = used.checked_add(1)?;
    let mut t = String::from("masque");
    push_if(&mut t, "contextid", ctx_id, 0);
    push_if(&mut t, "capsule", capsule, 0);
    Some(sd_tp(
        Protocol::Masque,
        t,
        payload.get(rest_start..)?.to_vec(),
        Some(TransportProto::Udp),
    ))
}
