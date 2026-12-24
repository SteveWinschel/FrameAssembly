//! Bearer Independent Call Control (`bicc`) reverse decompiler.
//!
//! Standard: ITU-T Q.1901.

use crate::ast::Protocol;
use crate::reverse::carriers::{c_le_u32, push_bytes_if, push_flag_if};
use crate::reverse::{ProtocolDissection, push_if};
use alloc::string::String;

/// Attempts to dissect a `bicc` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_bicc(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 6 {
        return None;
    }
    let cic = c_le_u32(payload, 0)?;
    let msgtype = *payload.get(4)?;
    let mut tokens = String::from("bicc");
    push_if(&mut tokens, "cic", cic, 1);
    match msgtype {
        0x10 => {}
        0x01 => push_flag_if(&mut tokens, "iam", true),
        0x06 => push_flag_if(&mut tokens, "acm", true),
        0x09 => push_flag_if(&mut tokens, "anm", true),
        0x0C => push_flag_if(&mut tokens, "rel", true),
        0x2C => push_flag_if(&mut tokens, "cpg", true),
        other => push_if(&mut tokens, "msgtype", other, 0x10),
    }
    let rest_start = if msgtype == 0x0C {
        if payload.len() < 10
            || payload.get(5) != Some(&0x02)
            || payload.get(7) != Some(&0x02)
            || payload.get(8) != Some(&0x80)
        {
            return None;
        }
        let optptr = *payload.get(6)?;
        let cause = *payload.get(9)? & 0x7F;
        push_if(&mut tokens, "optptr", optptr, 0);
        push_if(&mut tokens, "cause", cause, 16);
        10usize
    } else {
        let optptr = *payload.get(5)?;
        push_if(&mut tokens, "optptr", optptr, 0);
        6usize
    };
    let rest = payload.get(rest_start..)?;
    push_bytes_if(&mut tokens, "params", rest, &[]);
    Some(ProtocolDissection {
        protocol: Protocol::Bicc,
        tokens,
        residual_payload: alloc::vec::Vec::new(),
        explicit_transport: None,
    })
}
