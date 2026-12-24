//! Cboe Binary Order Entry (BOE v2) (`cboeboe`) reverse decompiler.
//!
//! Standard: Cboe BOE v2 Specification (<https://www.cboe.com/us/equities/support/technical/>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_le_u16, c_le_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect a `cboeboe` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_cboeboe(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 10 || payload.get(0..2) != Some(&[0xBA, 0xBA]) {
        return None;
    }
    let msglen = usize::from(c_le_u16(payload, 2)?);
    if msglen < 8 {
        return None;
    }
    let end = 2usize.checked_add(msglen)?;
    let body = payload.get(10..end)?;
    let mut t = String::from("cboeboe");
    push_if(&mut t, "msgtype", payload[4], 9);
    push_if(&mut t, "matchingunit", payload[5], 0);
    push_if(&mut t, "seqno", c_le_u32(payload, 6)?, 1);
    push_bytes_if(&mut t, "body", body, &[]);
    Some(sd(
        Protocol::Cboeboe,
        t,
        payload.get(end..).unwrap_or(&[]).to_vec(),
    ))
}
