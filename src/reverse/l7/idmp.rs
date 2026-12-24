//! X.519 Internet Directly Mapped Protocol (IDMP) (`idmp`) reverse decompiler.
//!
//! Standard: ITU-T X.519 IDMP (TCP 1102).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u32, push_bytes_if, read_der_tlv};
use crate::reverse::{ProtocolDissection, push_if, push_str_if};

/// Attempts to dissect an `idmp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_idmp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 6 {
        return None;
    }
    let ver = *payload.first()?;
    let final_flag = *payload.get(1)?;
    if !matches!(ver, 1 | 2) || !matches!(final_flag, 0 | 1) {
        return None;
    }
    let seg_len = c_be_u32(payload, 2)?;
    let seg_usize = usize::try_from(seg_len).ok()?;
    let end = 6usize.checked_add(seg_usize)?;
    if end > payload.len() {
        return None;
    }
    let body = payload.get(6..end)?;

    let mut tokens = String::from("idmp");
    push_if(&mut tokens, "idmpver", ver, 1);
    push_if(&mut tokens, "final", final_flag, 1);

    if !body.is_empty()
        && let Some((ptag, pval, p_end)) = read_der_tlv(body, 0)
        && (0xa0..=0xaa).contains(&ptag)
        && p_end == body.len()
    {
        if !(ver == 1 && final_flag == 1 && body == [0xa9, 0x02, 0x05, 0x00]) {
            push_if(&mut tokens, "pdutype", ptag - 0xa0, 0);
        }
        let mut pos = 0usize;
        while pos < pval.len() {
            let (tag, val, next) = read_der_tlv(pval, pos)?;
            match tag {
                0x80 if val.len() == 4 => push_if(&mut tokens, "invokeid", c_be_u32(val, 0)?, 0),
                0x81 if val.len() == 4 => push_if(&mut tokens, "opcode", c_be_u32(val, 0)?, 0),
                0x82 => push_str_if(&mut tokens, "protooid", core::str::from_utf8(val).ok()?, ""),
                0x83 => push_str_if(
                    &mut tokens,
                    "callingae",
                    core::str::from_utf8(val).ok()?,
                    "",
                ),
                0x84 => push_str_if(&mut tokens, "calledae", core::str::from_utf8(val).ok()?, ""),
                0x85 => push_bytes_if(&mut tokens, "argder", val, &[]),
                _ => {}
            }
            pos = next;
        }
    } else if !body.is_empty() {
        push_if(&mut tokens, "idmplen", seg_len, 0);
    }

    Some(ProtocolDissection {
        protocol: Protocol::Idmp,
        tokens,
        residual_payload: payload.get(end..)?.to_vec(),
        explicit_transport: None,
    })
}
