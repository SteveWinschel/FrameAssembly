//! Architecture for Control Networks (sACN/SDT) (`acn`) reverse decompiler.
//!
//! Standard: ANSI E1.17 ACN / E1.31 sACN (UDP 5568).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Attempts to dissect an `acn` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_acn(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 38 || payload.get(4..13) != Some(b"ASC-E1.17") {
        return None;
    }
    let preamble = c_be_u16(payload, 0)?;
    let postamble = c_be_u16(payload, 2)?;
    let pid_end = payload
        .get(4..16)?
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(12);
    let acnpid = core::str::from_utf8(payload.get(4..4 + pid_end)?).ok()?;
    let flags_len = c_be_u16(payload, 16)?;
    let flags = ((flags_len >> 8) as u8) & 0xF0;
    let pdulen = flags_len & 0x0FFF;
    let vector = c_be_u32(payload, 18)?;
    let cid = payload.get(22..38)?;
    let body_end = 16usize.checked_add(usize::from(pdulen))?;
    let body = if body_end >= 38 && body_end <= payload.len() {
        payload.get(38..body_end)?
    } else {
        payload.get(38..)?
    };
    let end = 38 + body.len();

    let mut t = String::from("acn");
    push_if(&mut t, "preamble", preamble, 16);
    push_if(&mut t, "postamble", postamble, 0);
    push_str_if(&mut t, "acnpid", acnpid, "ASC-E1.17");
    push_if(&mut t, "flags", flags, 0x70);
    push_if(&mut t, "vector", vector, 4);
    push_bytes_if(&mut t, "cid", cid, crate::builders::l7::acn::DEFAULT_CID);
    push_bytes_if(&mut t, "body", body, &[]);
    Some(sd(
        Protocol::Acn,
        t,
        payload.get(end..).unwrap_or(&[]).to_vec(),
    ))
}
