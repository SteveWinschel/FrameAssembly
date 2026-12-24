//! Aggregate Server Access Protocol (RSerPool ASAP) (`asap`) reverse decompiler.
//!
//! Standard: RFC 5352.

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::{c_be_u16, c_be_u32};
use crate::reverse::{push_if, push_ip_if, push_str_if};
use alloc::string::String;
use core::net::Ipv4Addr;

/// Attempts to dissect a `asap` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_asap(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 4 {
        return None;
    }
    let msgtype = *payload.first()?;
    let flags = *payload.get(1)?;
    let length = usize::from(c_be_u16(payload, 2)?);
    if length < 4 || payload.len() < length {
        return None;
    }
    let mut tokens = String::from("asap");
    push_if(&mut tokens, "msgtype", msgtype, 1);
    push_if(&mut tokens, "flags", flags, 0);
    let mut pos = 4usize;
    while pos + 4 <= length {
        let t = c_be_u16(payload, pos)?;
        let tl = usize::from(c_be_u16(payload, pos + 2)?);
        if tl < 4 || pos + tl > length {
            break;
        }
        let val = payload.get(pos + 4..pos + tl)?;
        match t {
            0x000D => {
                if let Ok(s) = core::str::from_utf8(val) {
                    push_str_if(&mut tokens, "poolhandle", s, "");
                }
            }
            0x000A if val.len() == 4 => push_if(&mut tokens, "peid", c_be_u32(val, 0)?, 0),
            0x0001 if val.len() == 4 => push_ip_if(
                &mut tokens,
                "peip",
                Ipv4Addr::new(val[0], val[1], val[2], val[3]),
                Ipv4Addr::UNSPECIFIED,
            ),
            0x0003 if val.len() >= 2 => push_if(&mut tokens, "peport", c_be_u16(val, 0)?, 0),
            _ => {}
        }
        let step = (tl + 3) & !3;
        pos += step;
    }
    Some(ProtocolDissection {
        protocol: Protocol::Asap,
        tokens,
        residual_payload: payload.get(length..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
