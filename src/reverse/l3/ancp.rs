//! Access Node Control Protocol (ANCP) (`ancp`) reverse decompiler.
//!
//! Standard: RFC 6320.

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::{c_be_u16, c_be_u32};
use crate::reverse::{push_if, push_mac_if};
use alloc::string::String;

/// Attempts to dissect a `ancp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ancp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 20 {
        return None;
    }
    let ver = *payload.first()?;
    let msgtype = *payload.get(1)?;
    let timer = c_be_u16(payload, 2)?;
    let length = usize::from(c_be_u16(payload, 4)?);
    let part = *payload.get(6)?;
    let tid = (u32::from(*payload.get(7)?) << 16)
        | (u32::from(*payload.get(8)?) << 8)
        | u32::from(*payload.get(9)?);
    let mut tokens = String::from("ancp");
    push_if(&mut tokens, "version", ver, 50);
    push_if(&mut tokens, "msgtype", msgtype, 10);
    push_if(&mut tokens, "timer", timer, 0);
    push_if(&mut tokens, "partitionid", part, 0);
    push_if(&mut tokens, "transid", tid, 0);
    let consumed = if length >= 28 && payload.len() >= 28 {
        let s = payload.get(10..16)?;
        let r = payload.get(16..22)?;
        push_if(&mut tokens, "length", length as u16, 28);
        push_mac_if(
            &mut tokens,
            "sendername",
            [s[0], s[1], s[2], s[3], s[4], s[5]],
            [0; 6],
        );
        push_mac_if(
            &mut tokens,
            "receivername",
            [r[0], r[1], r[2], r[3], r[4], r[5]],
            [0; 6],
        );
        push_if(&mut tokens, "senderport", c_be_u32(payload, 22)?, 0);
        28usize
    } else {
        push_if(&mut tokens, "length", length as u16, 20);
        20usize
    };
    Some(ProtocolDissection {
        protocol: Protocol::Ancp,
        tokens,
        residual_payload: payload.get(consumed..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
