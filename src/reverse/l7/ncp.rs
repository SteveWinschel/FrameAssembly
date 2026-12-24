//! NetWare Core Protocol (NCP over TCP) (`ncp`) reverse decompiler.
//!
//! Standard: Novell NetWare Core Protocol (NCP-over-TCP, IANA 524).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if};

/// Attempts to dissect an `ncp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ncp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 23 {
        return None;
    }
    let magic = match payload.get(0..4)? {
        b"DmdT" => "req",
        b"tNcP" => "rep",
        _ => return None,
    };
    let total_len = usize::try_from(c_be_u32(payload, 4)?).ok()?;
    if total_len < 23 || total_len > payload.len() {
        return None;
    }
    let frame = payload.get(..total_len)?;
    let ncpver = c_be_u32(frame, 8)?;
    let replybuf = c_be_u32(frame, 12)?;
    let ncptype = c_be_u16(frame, 16)?;
    let ncpseq = *frame.get(18)?;
    let connlo = *frame.get(19)?;
    let task = *frame.get(20)?;
    let connhi = *frame.get(21)?;
    let func = *frame.get(22)?;
    let (subfunc, bodyhex) = if frame.len() >= 24 {
        (*frame.get(23)?, frame.get(24..)?)
    } else {
        (0u8, &[][..])
    };

    let mut tokens = String::from("ncp");
    push_str_if(&mut tokens, "magic", magic, "req");
    push_if(&mut tokens, "ncpver", ncpver, 1);
    push_if(&mut tokens, "replybuf", replybuf, 4096);
    push_if(&mut tokens, "ncptype", ncptype, 4369);
    push_if(&mut tokens, "ncpseq", ncpseq, 0);
    push_if(&mut tokens, "connlo", connlo, 255);
    push_if(&mut tokens, "task", task, 0);
    push_if(&mut tokens, "connhi", connhi, 255);
    push_if(&mut tokens, "func", func, 0);
    push_if(&mut tokens, "subfunc", subfunc, 0);
    push_bytes_if(&mut tokens, "bodyhex", bodyhex, &[]);

    Some(ProtocolDissection {
        protocol: Protocol::Ncp,
        tokens,
        residual_payload: payload.get(total_len..)?.to_vec(),
        explicit_transport: None,
    })
}
