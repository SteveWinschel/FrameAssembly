//! ITU-T H.283 Logical Channel Transport (`lct`) reverse decompiler.
//!
//! Standard: ITU-T Recommendation H.283 (LCT over UDP).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32};
use crate::reverse::{ProtocolDissection, push_hex, push_if, sd};

/// Attempts to dissect an `lct` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_lct(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 16 || payload.get(12..16) != Some(&[0u8; 4]) {
        return None;
    }
    let ver_res = *payload.first()?;
    if (ver_res & 0x0F) != 0 {
        return None;
    }
    let version = ver_res >> 4;
    let hdrlen = *payload.get(1)?;
    let flags = c_be_u16(payload, 2)?;
    let ts = c_be_u32(payload, 4)?;
    let seqnum = c_be_u32(payload, 8)?;

    let mut out = String::from("lct");
    push_if(&mut out, "version", version, 1);
    push_if(&mut out, "hdrlen", hdrlen, 0);
    push_hex(&mut out, "flags", u64::from(flags), 0, 4);
    push_if(&mut out, "ts", ts, 0);
    push_if(&mut out, "seqnum", seqnum, 0);
    Some(sd(
        Protocol::Lct,
        out,
        payload.get(16..).unwrap_or(&[]).to_vec(),
    ))
}
