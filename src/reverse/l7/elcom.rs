//! ELCOM-90 Communication Protocol (`elcom`) reverse decompiler.
//!
//! Standard: SINTEF ELCOM-90 (IEC 60870-6 predecessor).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bool_if};
use crate::reverse::{ProtocolDissection, push_hex, push_if, push_str_if, sd};

/// Attempts to dissect a `elcom` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_elcom(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 4 {
        return None;
    }
    let elcom_len = usize::from(c_be_u16(payload, 0)?);
    let total_len = elcom_len.checked_add(2)?;
    if total_len < 4 || total_len > payload.len() {
        return None;
    }
    let pdutype = *payload.get(2)?;
    let response = (*payload.get(3)? & 0x01) != 0;

    let mut tokens = String::from("elcom");
    push_hex(&mut tokens, "pdutype", u64::from(pdutype), 0x20, 2);
    push_bool_if(&mut tokens, "response", response, false);

    if total_len >= 16 {
        let version = *payload.get(4)?;
        let result = *payload.get(5)?;
        let reason = *payload.get(6)?;
        let grouptype = *payload.get(7)?;
        let groupnum = *payload.get(8)?;
        let groupprio = *payload.get(9)?;
        let groupsize = *payload.get(10)?;
        let groupidx1 = c_be_u16(payload, 11)?;
        let groupidx2 = c_be_u16(payload, 13)?;
        let oid_len = usize::from(*payload.get(15)?);
        let oid_end = 16usize.checked_add(oid_len)?;
        if oid_end > total_len {
            return None;
        }
        let oid = core::str::from_utf8(payload.get(16..oid_end)?).ok()?;
        push_if(&mut tokens, "reason", reason, 0);
        push_if(&mut tokens, "result", result, 0);
        push_if(&mut tokens, "version", version, 1);
        push_if(&mut tokens, "grouptype", grouptype, 1);
        push_if(&mut tokens, "groupnum", groupnum, 1);
        push_if(&mut tokens, "groupprio", groupprio, 0);
        push_if(&mut tokens, "groupsize", groupsize, 1);
        push_if(&mut tokens, "groupidx1", groupidx1, 1);
        push_if(&mut tokens, "groupidx2", groupidx2, 1);
        push_str_if(&mut tokens, "oid", oid, "");
    }

    let residual = payload.get(total_len..).unwrap_or(&[]).to_vec();
    Some(sd(Protocol::Elcom, tokens, residual))
}
