//! Canon BJNP Printing/Scanning Protocol (`bjnp`) reverse decompiler.
//!
//! Standard: Canon BJNP Protocol (UDP 8611-8614).

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bool_if, push_bytes_if};
use crate::reverse::{push_if, push_str_if};
use alloc::string::String;

/// Attempts to dissect a `bjnp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_bjnp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 16 {
        return None;
    }
    let m = payload.get(..4)?;
    if m != b"BJNP" && m != b"MFNP" {
        return None;
    }
    let magic = core::str::from_utf8(m).ok()?;
    let dt_raw = *payload.get(4)?;
    let resp = (dt_raw & 0x80) != 0;
    let devtype = dt_raw & 0x7F;
    let cmdcode = *payload.get(5)?;
    let seqno = c_be_u16(payload, 8)?;
    let sid = c_be_u16(payload, 10)?;
    let paylen = c_be_u32(payload, 12)?;
    let mut tokens = String::from("bjnp");
    push_str_if(&mut tokens, "magic", magic, "BJNP");
    push_if(&mut tokens, "devtype", devtype, 2);
    push_bool_if(&mut tokens, "response", resp, false);
    push_if(&mut tokens, "cmdcode", cmdcode, 1);
    push_if(&mut tokens, "seqno", seqno, 0);
    push_if(&mut tokens, "sessionid", sid, 1);
    let end = 16usize.checked_add(paylen as usize)?.min(payload.len());
    if paylen > 0 {
        push_if(&mut tokens, "paylen", paylen, 0);
        push_bytes_if(&mut tokens, "body", payload.get(16..end)?, &[]);
    }
    Some(ProtocolDissection {
        protocol: Protocol::Bjnp,
        tokens,
        residual_payload: payload.get(end..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
