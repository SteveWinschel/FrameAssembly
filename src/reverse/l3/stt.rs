//! Stateless Transport Tunneling (STT) (`stt`) reverse decompiler.
//!
//! Standard: draft-davie-stt-08 (IANA TCP 7471).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u64};
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect an `stt` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_stt(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l3::stt::DEFAULT_BODY;
    if payload.len() < 18
        || payload.first().copied() != Some(0)
        || payload.get(4..6) != Some(&[0, 0])
    {
        return None;
    }
    let sttflags = *payload.get(1)?;
    let l4offset = c_be_u16(payload, 2)?;
    let sttmss = c_be_u16(payload, 6)?;
    let tci = c_be_u16(payload, 8)?;
    let sttpcp = u8::try_from((tci >> 13) & 0x07).unwrap_or(0);
    let sttvlan = tci & 0x0FFF;
    let contextid = c_be_u64(payload, 10)?;
    let mut tokens = String::from("stt");
    push_if(&mut tokens, "sttflags", sttflags, 2);
    push_if(&mut tokens, "l4offset", l4offset, 0x0022);
    push_if(&mut tokens, "sttmss", sttmss, 1460);
    push_if(&mut tokens, "sttvlan", sttvlan, 0);
    push_if(&mut tokens, "sttpcp", sttpcp, 0);
    push_if(&mut tokens, "contextid", contextid, 1);
    let resid_start =
        if payload.len() >= def.len() && payload.get(18..def.len()) == def.get(18..def.len()) {
            def.len()
        } else {
            18usize
        };
    Some(ProtocolDissection {
        protocol: Protocol::Stt,
        tokens,
        residual_payload: payload.get(resid_start..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
