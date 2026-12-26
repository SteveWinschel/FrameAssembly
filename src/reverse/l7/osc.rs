//! Open Sound Control (OSC 1.0/1.1) (`osc`) reverse decompiler.
//!
//! Standard: Open Sound Control 1.0/1.1 Specification (opensoundcontrol.stanford.edu).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u32, push_bytes_if};
use crate::reverse::l7::is_printable_ascii_str;
use crate::reverse::{ProtocolDissection, push_str_if, sd};

/// Reads a NUL-terminated, 4-byte-padded OSC string from `buf`.
fn read_osc_str(buf: &[u8]) -> Option<(&str, &[u8])> {
    let nul = buf.iter().position(|&b| b == 0)?;
    let s = is_printable_ascii_str(buf.get(..nul)?)?;
    let padded_len = (nul.checked_add(4)?) & !3usize;
    if buf.len() < padded_len {
        return None;
    }
    if buf.get(nul..padded_len)?.iter().any(|&b| b != 0) {
        return None;
    }
    Some((s, buf.get(padded_len..)?))
}

/// Attempts to dissect a `osc` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_osc(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 12 {
        return None;
    }
    let length = c_be_u32(payload, 0)?;
    let msg_len = usize::try_from(length).ok()?;
    let end = 4usize.checked_add(msg_len)?;
    let msg = payload.get(4..end)?;
    let (path, r1) = read_osc_str(msg)?;
    if !path.starts_with('/') && !path.starts_with('#') {
        return None;
    }
    let (typetag, data) = read_osc_str(r1)?;
    if !typetag.starts_with(',') {
        return None;
    }
    let mut t = String::from("osc");
    push_str_if(&mut t, "path", path, "/ping");
    push_str_if(&mut t, "typetag", typetag, ",");
    push_bytes_if(&mut t, "data", data, &[]);
    Some(sd(Protocol::Osc, t, payload.get(end..)?.to_vec()))
}
