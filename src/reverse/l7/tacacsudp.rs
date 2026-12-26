//! Classic TACACS (RFC 1492, UDP 49) (`tacacsudp`) reverse decompiler.
//!
//! Standard: RFC 1492 (An Access Control Protocol, Sometimes Called TACACS).

use alloc::string::String;
use alloc::vec::Vec;
use core::net::Ipv4Addr;

use crate::ast::Protocol;
use crate::reverse::carriers::c_be_u16;
use crate::reverse::{ProtocolDissection, push_hex, push_if, push_ip_if, push_str_if};

/// Attempts to dissect a `tacacsudp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_tacacsudp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 16 || payload.get(14..16)? != [0x00, 0x00] {
        return None;
    }
    let version = *payload.first()?;
    let msg_type = *payload.get(1)?;
    if !matches!(version, 0x00 | 0x80) || !(1..=12).contains(&msg_type) {
        return None;
    }
    let nonce = c_be_u16(payload, 2)?;
    let userlen = *payload.get(4)?;
    let passlen = *payload.get(5)?;
    let dest = Ipv4Addr::new(
        *payload.get(6)?,
        *payload.get(7)?,
        *payload.get(8)?,
        *payload.get(9)?,
    );
    let response = *payload.get(10)?;
    let reason = *payload.get(11)?;
    let destport = c_be_u16(payload, 12)?;
    let tail = payload.get(16..)?;
    let (uname, residual) = if !tail.is_empty()
        && usize::from(userlen) <= tail.len()
        && let Ok(s) = core::str::from_utf8(tail.get(..usize::from(userlen))?)
        && s.bytes().all(|b| (0x20..=0x7E).contains(&b))
    {
        (s, tail.get(usize::from(userlen)..)?)
    } else {
        ("", tail)
    };
    let default_userlen = u8::try_from(uname.len()).unwrap_or(u8::MAX);

    let mut tokens = String::from("tacacsudp");
    push_hex(&mut tokens, "version", u64::from(version), 0, 2);
    push_if(&mut tokens, "type", msg_type, 1);
    push_if(&mut tokens, "nonce", nonce, 1);
    push_if(&mut tokens, "userlen", userlen, default_userlen);
    push_if(&mut tokens, "passlen", passlen, 0);
    push_if(&mut tokens, "response", response, 1);
    push_if(&mut tokens, "reason", reason, 1);
    push_ip_if(&mut tokens, "destaddr", dest, Ipv4Addr::new(10, 0, 0, 1));
    push_if(&mut tokens, "destport", destport, 0);
    push_str_if(&mut tokens, "username", uname, "");

    Some(ProtocolDissection {
        protocol: Protocol::Tacacsudp,
        tokens,
        residual_payload: if residual.is_empty() {
            Vec::new()
        } else {
            residual.to_vec()
        },
        explicit_transport: None,
    })
}
