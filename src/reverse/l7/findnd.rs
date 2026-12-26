//! Find Identification of Network Devices (`findnd`) reverse decompiler.
//!
//! Standard: FIND Device Identification Protocol (UDP 1001).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Reads one NUL-terminated UTF-8 string starting at `off`, returning `(str, next_off)`.
fn read_cstr(data: &[u8], off: usize) -> Option<(&str, usize)> {
    let slice = data.get(off..)?;
    let nul = slice.iter().position(|&b| b == 0)?;
    let text = core::str::from_utf8(slice.get(..nul)?).ok()?;
    Some((text, off.checked_add(nul + 1)?))
}

/// Attempts to dissect a `findnd` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_findnd(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 21 || *payload.get(1)? != 0 {
        return None;
    }
    let opcode = *payload.first()?;
    let targethw = payload.get(2..8)?;
    let mfgcode = c_be_u16(payload, 8)?;
    let (targettype, off1) = read_cstr(payload, 10)?;
    let (targetpos, off2) = read_cstr(payload, off1)?;
    let (literalname, off3) = read_cstr(payload, off2)?;
    let consumed = off3.max(21);
    if off3 < 21 && payload.get(off3..21)?.iter().any(|&b| b != 0) {
        return None;
    }

    let mut out = String::from("findnd");
    push_if(&mut out, "opcode", opcode, 1);
    push_bytes_if(&mut out, "targethw", targethw, &[0u8; 6]);
    push_if(&mut out, "mfgcode", mfgcode, 0);
    push_str_if(&mut out, "targettype", targettype, "");
    push_str_if(&mut out, "targetpos", targetpos, "");
    push_str_if(&mut out, "literalname", literalname, "");
    Some(sd(
        Protocol::Findnd,
        out,
        payload.get(consumed..).unwrap_or(&[]).to_vec(),
    ))
}
