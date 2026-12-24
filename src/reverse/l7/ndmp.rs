//! Network Data Management Protocol (NDMP) (`ndmp`) reverse decompiler.
//!
//! Standard: SNIA NDMP v4 Specification.

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u32, push_bool_if, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if};

/// Attempts to dissect an `ndmp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ndmp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 40 {
        return None;
    }
    let rm = c_be_u32(payload, 0)?;
    let lastfrag = (rm & 0x8000_0000) != 0;
    let rec_len = usize::try_from(rm & 0x7FFF_FFFF).ok()?;
    let end = 4usize.checked_add(rec_len)?;
    let inner = payload.get(4..end)?;
    if inner.len() < 36 {
        return None;
    }

    let ndmpseq = c_be_u32(inner, 0)?;
    let timestamp = c_be_u32(inner, 4)?;
    let msgtype = c_be_u32(inner, 8)?;
    if msgtype > 1 {
        return None;
    }
    let message = c_be_u32(inner, 12)?;
    let replyseq = c_be_u32(inner, 16)?;
    let error = c_be_u32(inner, 20)?;
    let reason = c_be_u32(inner, 24)?;
    let ndmpver = c_be_u32(inner, 28)?;
    let text_len = usize::try_from(c_be_u32(inner, 32)?).ok()?;
    let text_end = 36usize.checked_add(text_len)?;
    let textreason = core::str::from_utf8(inner.get(36..text_end)?).ok()?;
    let pad = (4 - (text_len % 4)) % 4;
    let body_off = text_end.checked_add(pad)?;
    let bodyhex = inner.get(body_off..)?;

    let mut tokens = String::from("ndmp");
    push_if(&mut tokens, "ndmpver", ndmpver, 4);
    push_if(&mut tokens, "msgtype", msgtype, 0);
    push_if(&mut tokens, "message", message, 1282);
    push_if(&mut tokens, "ndmpseq", ndmpseq, 1);
    push_if(&mut tokens, "timestamp", timestamp, 1_700_000_000);
    push_if(&mut tokens, "replyseq", replyseq, 0);
    push_if(&mut tokens, "error", error, 0);
    push_if(&mut tokens, "reason", reason, 0);
    push_bool_if(&mut tokens, "lastfrag", lastfrag, true);
    push_str_if(&mut tokens, "textreason", textreason, "");
    push_bytes_if(&mut tokens, "bodyhex", bodyhex, &[]);

    Some(ProtocolDissection {
        protocol: Protocol::Ndmp,
        tokens,
        residual_payload: payload.get(end..)?.to_vec(),
        explicit_transport: None,
    })
}
