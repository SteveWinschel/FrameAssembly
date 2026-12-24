//! Erlang Distribution Protocol (`erldp`) reverse decompiler.
//!
//! Standard: Erlang/OTP Distribution Protocol (TCP dynamic via EPMD).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32};
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Attempts to dissect an `erldp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_erldp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 9 {
        return None;
    }
    let len = usize::from(c_be_u16(payload, 0)?);
    let end = 2usize.checked_add(len)?;
    if len < 7 || end > payload.len() {
        return None;
    }
    let tag = core::str::from_utf8(payload.get(2..3)?).ok()?;
    let ver = c_be_u16(payload, 3)?;
    let flags = c_be_u32(payload, 5)?;
    let node = core::str::from_utf8(payload.get(9..end)?).ok()?;
    let mut t = String::from("erldp");
    push_str_if(&mut t, "tag", tag, "n");
    push_if(&mut t, "version", ver, 5);
    push_if(&mut t, "flags", flags, 0);
    push_str_if(&mut t, "nodename", node, "node@host");
    Some(sd(
        Protocol::Erldp,
        t,
        payload.get(end..).unwrap_or(&[]).to_vec(),
    ))
}
