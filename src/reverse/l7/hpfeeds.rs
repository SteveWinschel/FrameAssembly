//! HPFEEDS Honeypot Feeds Protocol (`hpfeeds`) reverse decompiler.
//!
//! Standard: Honeynet Project HPFEEDS Wire Protocol (TCP 10000).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Attempts to dissect an `hpfeeds` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_hpfeeds(payload: &[u8]) -> Option<ProtocolDissection> {
    // Disjoint from baseline ndmp XDR record-mark (bit 31 set) on TCP 10000.
    if payload.len() < 5 || payload[4] > 5 {
        return None;
    }
    let msglen = usize::try_from(c_be_u32(payload, 0)?).ok()?;
    if msglen < 5 || msglen > payload.len() {
        return None;
    }
    let opcode = payload[4];
    let body = payload.get(5..msglen)?;
    let mut t = String::from("hpfeeds");
    push_if(&mut t, "opcode", opcode, 1);

    match opcode {
        0 => {
            if let Ok(err) = core::str::from_utf8(body) {
                push_str_if(&mut t, "errmsg", err, "");
            }
        }
        1 if !body.is_empty() => {
            let slen = usize::from(body[0]);
            let srv = core::str::from_utf8(body.get(1..1 + slen)?).ok()?;
            let nonce = body.get(1 + slen..)?;
            push_str_if(&mut t, "server", srv, "srv1");
            push_bytes_if(
                &mut t,
                "nonce",
                nonce,
                crate::builders::l7::hpfeeds::DEFAULT_NONCE,
            );
        }
        2 if !body.is_empty() => {
            let ilen = usize::from(body[0]);
            let ident = core::str::from_utf8(body.get(1..1 + ilen)?).ok()?;
            let secret = body.get(1 + ilen..)?;
            push_str_if(&mut t, "ident", ident, "");
            push_bytes_if(&mut t, "secret", secret, &[]);
        }
        3..=5 if !body.is_empty() => {
            let ilen = usize::from(body[0]);
            let ident = core::str::from_utf8(body.get(1..1 + ilen)?).ok()?;
            let coff = 1 + ilen;
            push_str_if(&mut t, "ident", ident, "");
            if let Some(&clen) = body.get(coff) {
                let chan =
                    core::str::from_utf8(body.get(coff + 1..coff + 1 + usize::from(clen))?).ok()?;
                push_str_if(&mut t, "channel", chan, "");
            }
        }
        _ => {}
    }
    Some(sd(
        Protocol::Hpfeeds,
        t,
        payload.get(msglen..).unwrap_or(&[]).to_vec(),
    ))
}
