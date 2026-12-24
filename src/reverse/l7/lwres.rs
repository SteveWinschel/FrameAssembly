//! ISC BIND9 Lightweight Resolver (`lwres`) reverse decompiler.
//!
//! Standard: ISC BIND9 LWRES.

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_flag_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if};
use alloc::string::String;

/// Attempts to dissect a `lwres` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_lwres(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 32 {
        return None;
    }
    let plen = usize::try_from(c_be_u32(payload, 0)?).ok()?;
    let end = 4usize.checked_add(plen)?;
    if end < 32 || end > payload.len() {
        return None;
    }
    let version = c_be_u16(payload, 4)?;
    let pktflags = c_be_u16(payload, 6)?;
    let serial = c_be_u32(payload, 8)?;
    let opcode = c_be_u32(payload, 12)?;
    let result = c_be_u32(payload, 16)?;
    let recvlen = c_be_u32(payload, 20)?;
    let authtype = c_be_u16(payload, 24)?;

    let mut tokens = String::from("lwres");
    match opcode {
        0 => {}
        0x0001_0001 => push_flag_if(&mut tokens, "gabn", true),
        0x0001_0002 => push_flag_if(&mut tokens, "gnba", true),
        0x0001_0003 => push_flag_if(&mut tokens, "grbn", true),
        other => push_if(&mut tokens, "opcode", other, 0),
    }
    push_if(&mut tokens, "version", version, 0);
    push_if(&mut tokens, "pktflags", pktflags, 0);
    push_if(&mut tokens, "serial", serial, 1);
    push_if(&mut tokens, "result", result, 0);
    push_if(&mut tokens, "recvlen", recvlen, 4096);
    push_if(&mut tokens, "authtype", authtype, 0);

    let qlen = usize::from(c_be_u16(payload, 30)?);
    let pos = if qlen > 0 {
        let q_end = 32usize.checked_add(qlen)?;
        let qn = core::str::from_utf8(payload.get(32..q_end)?).ok()?;
        push_str_if(&mut tokens, "queryname", qn, "");
        q_end.checked_add(1)?.min(end)
    } else {
        32usize
    };
    Some(ProtocolDissection {
        protocol: Protocol::Lwres,
        tokens,
        residual_payload: payload.get(pos..end)?.to_vec(),
        explicit_transport: None,
    })
}
