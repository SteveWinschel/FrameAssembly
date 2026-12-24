//! ATM over TCP (ATMTCP) (`atmtcp`) reverse decompiler.
//!
//! Standard: Linux atm-tools ATMTCP (IANA TCP 2812).

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bytes_if, push_flag_if};
use crate::reverse::push_if;
use alloc::string::String;

/// Attempts to dissect a `atmtcp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_atmtcp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 8 {
        return None;
    }
    let vpi = c_be_u16(payload, 0)?;
    let vci = c_be_u16(payload, 2)?;
    let length = c_be_u32(payload, 4)?;
    let mut tokens = String::from("atmtcp");
    push_if(&mut tokens, "vpi", vpi, 0);
    push_if(&mut tokens, "vci", vci, 32);
    if length == 0xFFFF_FFFF && payload.len() >= 21 {
        push_flag_if(&mut tokens, "control", true);
        push_if(&mut tokens, "cmdtype", c_be_u32(payload, 8)?, 0);
        push_if(&mut tokens, "result", c_be_u32(payload, 12)?, 0);
        push_if(&mut tokens, "qosclass", *payload.get(16)?, 0);
        push_if(&mut tokens, "pcr", c_be_u32(payload, 17)?, 0);
        return Some(ProtocolDissection {
            protocol: Protocol::Atmtcp,
            tokens,
            residual_payload: payload.get(21..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    let end = 8usize.checked_add(length as usize)?.min(payload.len());
    if length > 0 {
        push_if(&mut tokens, "length", length, 0);
        push_bytes_if(&mut tokens, "body", payload.get(8..end)?, &[]);
    }
    Some(ProtocolDissection {
        protocol: Protocol::Atmtcp,
        tokens,
        residual_payload: payload.get(end..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
