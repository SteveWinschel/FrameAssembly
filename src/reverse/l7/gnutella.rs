//! Gnutella P2P Protocol (`gnutella`) reverse decompiler.
//!
//! Standard: Gnutella v0.4 / v0.6 Protocol (TCP 6346).

use alloc::string::String;
use core::net::Ipv4Addr;

use crate::ast::Protocol;
use crate::builders::l7::gnutella::DEFAULT_PONG_IP;
use crate::reverse::carriers::{c_le_u16, c_le_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_hex, push_if, push_ip_if, push_str_if, sd};

/// Attempts to dissect a `gnutella` handshake or 23-byte binary descriptor.
pub(crate) fn dissect_gnutella(payload: &[u8]) -> Option<ProtocolDissection> {
    if let Some(rest) = payload.strip_prefix(b"GNUTELLA CONNECT/") {
        let crlf_pos = rest.windows(4).position(|w| w == b"\r\n\r\n")?;
        let ver = core::str::from_utf8(rest.get(..crlf_pos)?).ok()?;
        let end = 17usize.checked_add(crlf_pos)?.checked_add(4)?;
        let mut tokens = String::from("gnutella");
        push_str_if(&mut tokens, "version", ver, "0.6");
        let residual = payload.get(end..).unwrap_or(&[]).to_vec();
        return Some(sd(Protocol::Gnutella, tokens, residual));
    }

    if payload.len() < 23 {
        return None;
    }
    let descid = payload.get(0..16)?;
    let dtype = *payload.get(16)?;
    if !matches!(dtype, 0x00 | 0x01 | 0x40 | 0x80 | 0x81) {
        return None;
    }
    let gttl = *payload.get(17)?;
    let hops = *payload.get(18)?;
    let plen = usize::try_from(c_le_u32(payload, 19)?).ok()?;
    let total_len = 23usize.checked_add(plen)?;
    if total_len > payload.len() {
        return None;
    }
    let desc_body = payload.get(23..total_len)?;

    let mut tokens = String::from("gnutella");
    match dtype {
        0x00 => push_str_if(&mut tokens, "mode", "ping", "handshake"),
        0x01 => push_str_if(&mut tokens, "mode", "pong", "handshake"),
        0x40 => push_str_if(&mut tokens, "mode", "push", "handshake"),
        0x80 => push_str_if(&mut tokens, "mode", "query", "handshake"),
        _ => push_hex(&mut tokens, "desctype", u64::from(dtype), 0, 2),
    }
    push_bytes_if(&mut tokens, "descid", descid, &[0u8; 16]);
    push_if(&mut tokens, "gttl", gttl, 7);
    push_if(&mut tokens, "hops", hops, 0);

    match dtype {
        0x01 if desc_body.len() >= 14 => {
            let pongport = c_le_u16(desc_body, 0)?;
            let ip_octets: [u8; 4] = desc_body.get(2..6)?.try_into().ok()?;
            let pongip = Ipv4Addr::from(ip_octets);
            let files = c_le_u32(desc_body, 6)?;
            let kbytes = c_le_u32(desc_body, 10)?;
            push_if(&mut tokens, "pongport", pongport, 6346);
            push_ip_if(
                &mut tokens,
                "pongip",
                pongip,
                Ipv4Addr::from(DEFAULT_PONG_IP),
            );
            push_if(&mut tokens, "files", files, 0);
            push_if(&mut tokens, "kbytes", kbytes, 0);
        }
        0x40 if desc_body.len() >= 26 => {
            let ip_octets: [u8; 4] = desc_body.get(20..24)?.try_into().ok()?;
            let pongip = Ipv4Addr::from(ip_octets);
            let pongport = c_le_u16(desc_body, 24)?;
            push_if(&mut tokens, "pongport", pongport, 6346);
            push_ip_if(
                &mut tokens,
                "pongip",
                pongip,
                Ipv4Addr::from(DEFAULT_PONG_IP),
            );
        }
        0x80 if desc_body.len() >= 3 => {
            let sbytes = desc_body.get(2..)?;
            let nul = sbytes.iter().position(|&b| b == 0).unwrap_or(sbytes.len());
            let search = core::str::from_utf8(sbytes.get(..nul)?).ok()?;
            push_str_if(&mut tokens, "search", search, "");
        }
        _ => {}
    }

    let residual = payload.get(total_len..).unwrap_or(&[]).to_vec();
    Some(sd(Protocol::Gnutella, tokens, residual))
}
