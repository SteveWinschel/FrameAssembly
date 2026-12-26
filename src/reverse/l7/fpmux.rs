//! Huawei FP Multiplexing Header (`fpmux`) reverse decompiler.
//!
//! Standard: Huawei Iub/FP Multiplexing Header over UDP.

use alloc::string::String;

use crate::ast::Protocol;
use crate::builders::l7::fpmux::DEFAULT_FP_BODY;
use crate::reverse::carriers::{c_be_u16, push_bytes_if, push_flag_if};
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect an `fpmux` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_fpmux(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 3 {
        return None;
    }
    let header_word = c_be_u16(payload, 0)?;
    let extflag = (header_word & 0x8000) != 0;
    let uid = header_word & 0x7FFF;
    let length = *payload.get(2)?;
    let body_end = 3usize.checked_add(usize::from(length))?;
    let (body, residual_off) = if body_end <= payload.len() {
        (payload.get(3..body_end)?, body_end)
    } else {
        (payload.get(3..)?, payload.len())
    };
    let auto_len = u8::try_from(body.len()).ok()?;

    let mut out = String::from("fpmux");
    push_if(&mut out, "uid", uid, 0x0101);
    push_flag_if(&mut out, "extflag", extflag);
    if length != auto_len {
        push_if(&mut out, "length", length, auto_len);
    }
    if body.is_empty() {
        out.push_str(" body \"\"");
    } else {
        push_bytes_if(&mut out, "body", body, DEFAULT_FP_BODY);
    }
    Some(sd(
        Protocol::Fpmux,
        out,
        payload.get(residual_off..).unwrap_or(&[]).to_vec(),
    ))
}
