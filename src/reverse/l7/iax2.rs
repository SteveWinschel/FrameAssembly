//! Inter-Asterisk eXchange v2 (`iax2`) reverse decompiler.
//!
//! Standard: RFC 5456.

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_flag_if};
use crate::reverse::{ProtocolDissection, push_if};
use alloc::string::String;

/// Attempts to dissect a `iax2` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_iax2(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 4 {
        return None;
    }
    let w0 = c_be_u16(payload, 0)?;
    let mut tokens = String::from("iax2");
    if (w0 & 0x8000) == 0 {
        let ts = u32::from(c_be_u16(payload, 2)?);
        push_flag_if(&mut tokens, "mini", true);
        push_if(&mut tokens, "srccall", w0, 1);
        push_if(&mut tokens, "timestamp", ts, 1000);
        return Some(ProtocolDissection {
            protocol: Protocol::Iax2,
            tokens,
            residual_payload: payload.get(4..)?.to_vec(),
            explicit_transport: None,
        });
    }
    if payload.len() < 12 {
        return None;
    }
    let srccall = w0 & 0x7FFF;
    let dstcall = c_be_u16(payload, 2)? & 0x7FFF;
    let timestamp = c_be_u32(payload, 4)?;
    let oseqno = *payload.get(8)?;
    let iseqno = *payload.get(9)?;
    let frametype = *payload.get(10)?;
    let subclass = *payload.get(11)?;

    if frametype == 6 {
        match subclass {
            0x1E => {}
            0x01 => push_flag_if(&mut tokens, "newcall", true),
            0x02 => push_flag_if(&mut tokens, "ping", true),
            0x03 => push_flag_if(&mut tokens, "pong", true),
            0x04 => push_flag_if(&mut tokens, "ackframe", true),
            0x05 => push_flag_if(&mut tokens, "hangup", true),
            0x07 => push_flag_if(&mut tokens, "accept", true),
            0x0D => push_flag_if(&mut tokens, "regreq", true),
            other => push_if(&mut tokens, "subclass", other, 0x1E),
        }
    } else {
        push_if(&mut tokens, "frametype", frametype, 6);
        push_if(&mut tokens, "subclass", subclass, 0x1E);
    }
    push_if(&mut tokens, "srccall", srccall, 1);
    push_if(&mut tokens, "dstcall", dstcall, 0);
    push_if(&mut tokens, "timestamp", timestamp, 1000);
    push_if(&mut tokens, "oseqno", oseqno, 0);
    push_if(&mut tokens, "iseqno", iseqno, 0);
    Some(ProtocolDissection {
        protocol: Protocol::Iax2,
        tokens,
        residual_payload: payload.get(12..)?.to_vec(),
        explicit_transport: None,
    })
}
