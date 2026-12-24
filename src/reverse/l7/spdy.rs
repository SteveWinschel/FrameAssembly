//! SPDY Framing Protocol (v3) (`spdy`) reverse decompiler.
//!
//! Standard: Chromium SPDY Protocol Draft 3 (IANA TCP 6121).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bool_if, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `spdy` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_spdy(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 8 {
        return None;
    }
    let is_control = (*payload.first()? & 0x80) != 0;
    let flags = *payload.get(4)?;
    let len_s = payload.get(5..8)?;
    let flen = usize::try_from(u32::from_be_bytes([0, len_s[0], len_s[1], len_s[2]])).ok()?;
    let end = 8usize.checked_add(flen)?;
    let body = payload.get(8..end)?;

    let mut tokens = String::from("spdy");
    if is_control {
        let spdyver = c_be_u16(payload, 0)? & 0x7FFF;
        if !matches!(spdyver, 2 | 3) {
            return None;
        }
        let frametype = c_be_u16(payload, 2)?;
        push_if(&mut tokens, "spdyver", spdyver, 3);
        push_if(&mut tokens, "frametype", frametype, 6);
        push_if(&mut tokens, "flags", flags, 0);
        match frametype {
            6 if body.len() >= 4 => {
                push_if(&mut tokens, "pingid", c_be_u32(body, 0)?, 1);
            }
            7 if body.len() >= 8 => {
                push_if(&mut tokens, "pingid", c_be_u32(body, 0)?, 1);
                push_if(&mut tokens, "statuscode", c_be_u32(body, 4)?, 0);
            }
            3 if body.len() >= 8 => {
                push_if(&mut tokens, "streamid", c_be_u32(body, 0)? & 0x7FFF_FFFF, 1);
                push_if(&mut tokens, "statuscode", c_be_u32(body, 4)?, 0);
            }
            9 if body.len() >= 8 => {
                push_if(&mut tokens, "streamid", c_be_u32(body, 0)? & 0x7FFF_FFFF, 1);
                push_if(&mut tokens, "delta", c_be_u32(body, 4)? & 0x7FFF_FFFF, 0);
            }
            1 if body.len() >= 10 => {
                push_if(&mut tokens, "streamid", c_be_u32(body, 0)? & 0x7FFF_FFFF, 1);
                push_if(&mut tokens, "associd", c_be_u32(body, 4)? & 0x7FFF_FFFF, 0);
                push_if(&mut tokens, "priority", (*body.get(8)? >> 5) & 0x07, 0);
                push_bytes_if(&mut tokens, "bodyhex", body.get(10..)?, &[]);
            }
            2 | 8 if body.len() >= 4 => {
                push_if(&mut tokens, "streamid", c_be_u32(body, 0)? & 0x7FFF_FFFF, 1);
                push_bytes_if(&mut tokens, "bodyhex", body.get(4..)?, &[]);
            }
            4 if body == [0, 0, 0, 0] => {}
            _ => {
                push_bytes_if(&mut tokens, "bodyhex", body, &[]);
            }
        }
    } else {
        let streamid = c_be_u32(payload, 0)? & 0x7FFF_FFFF;
        push_bool_if(&mut tokens, "control", false, true);
        push_if(&mut tokens, "streamid", streamid, 1);
        push_if(&mut tokens, "flags", flags, 0);
        push_bytes_if(&mut tokens, "bodyhex", body, &[]);
    }

    Some(ProtocolDissection {
        protocol: Protocol::Spdy,
        tokens,
        residual_payload: payload.get(end..)?.to_vec(),
        explicit_transport: None,
    })
}
