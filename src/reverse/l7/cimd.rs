//! Nokia CIMD 2.0 SMSC Protocol (`cimd`) reverse decompiler.
//!
//! Standard: Nokia CIMD 2.0.

use crate::ast::Protocol;
use crate::reverse::carriers::push_flag_if;
use crate::reverse::{ProtocolDissection, push_if, push_str_if};
use alloc::string::String;

/// Attempts to dissect a `cimd` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_cimd(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 9 || payload.first() != Some(&0x02) {
        return None;
    }
    let etx = payload.iter().position(|&b| b == 0x03)?;
    let frame = core::str::from_utf8(payload.get(1..etx)?).ok()?;
    let bytes = frame.as_bytes();
    if bytes.get(2) != Some(&b':') || bytes.get(6) != Some(&b'\t') {
        return None;
    }
    let opcode: u8 = frame.get(0..2)?.parse().ok()?;
    let pktnum: u8 = frame.get(3..6)?.parse().ok()?;

    let mut tokens = String::from("cimd");
    match opcode {
        1 => {}
        2 => push_flag_if(&mut tokens, "logout", true),
        3 => push_flag_if(&mut tokens, "submitmsg", true),
        20 => push_flag_if(&mut tokens, "delivermsg", true),
        40 => push_flag_if(&mut tokens, "alive", true),
        other => push_if(&mut tokens, "opcode", other, 1),
    }
    push_if(&mut tokens, "pktnum", pktnum, 1);

    let mut omitck = false;
    let body = frame.get(7..)?;
    let mut parts = body.split('\t').peekable();
    while let Some(part) = parts.next() {
        if part.is_empty() {
            omitck = true;
            break;
        }
        if let Some(v) = part.strip_prefix("010:") {
            push_str_if(&mut tokens, "user", v, "user");
        } else if let Some(v) = part.strip_prefix("011:") {
            push_str_if(&mut tokens, "pass", v, "pass");
        } else if let Some(v) = part.strip_prefix("021:") {
            push_str_if(&mut tokens, "destaddr", v, "\0");
        } else if let Some(v) = part.strip_prefix("023:") {
            push_str_if(&mut tokens, "origaddr", v, "\0");
        } else if let Some(v) = part.strip_prefix("033:") {
            push_str_if(&mut tokens, "text", v, "\0");
        } else if parts.peek().is_none()
            && part.len() == 2
            && part.bytes().all(|b| b.is_ascii_hexdigit())
        {
            // Trailing 2-hex-digit checksum.
        } else {
            return None;
        }
    }
    push_flag_if(&mut tokens, "omitck", omitck);

    Some(ProtocolDissection {
        protocol: Protocol::Cimd,
        tokens,
        residual_payload: payload.get(etx + 1..)?.to_vec(),
        explicit_transport: None,
    })
}
