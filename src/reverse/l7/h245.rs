//! ITU-T H.245 Multimedia Control (`h245`) reverse decompiler.
//!
//! Standard: ITU-T Recommendation H.245 (Control Protocol for Multimedia Communication).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect an `h245` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_h245(payload: &[u8]) -> Option<ProtocolDissection> {
    let mut out = String::from("h245");
    let (per, residual_off) = if payload.len() >= 5 && payload.get(0..2) == Some(&[0x03, 0x00]) {
        let total = usize::from(c_be_u16(payload, 2)?);
        if total < 5 || total > payload.len() {
            return None;
        }
        (payload.get(4..total)?, total)
    } else if payload.len() >= 2 && (*payload.first()? & 0x80) == 0 && *payload.get(1)? <= 1 {
        out.push_str(" tpkt 0");
        (payload.get(0..2)?, 2usize)
    } else {
        return None;
    };

    if per.len() == 2 && (*per.first()? & 0x80) == 0 && *per.get(1)? <= 1 {
        let b0 = *per.first()?;
        let pdutype = (b0 >> 5) & 0x03;
        let msgchoice = b0 & 0x1F;
        let decision = *per.get(1)?;
        push_if(&mut out, "pdutype", pdutype, 1);
        push_if(&mut out, "msgchoice", msgchoice, 1);
        push_if(&mut out, "decision", decision, 0);
    } else {
        push_bytes_if(&mut out, "perbytes", per, &[]);
    }
    Some(sd(
        Protocol::H245,
        out,
        payload.get(residual_off..).unwrap_or(&[]).to_vec(),
    ))
}
