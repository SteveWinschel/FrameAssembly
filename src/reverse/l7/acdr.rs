//! AudioCodes Debug Recording (`acdr`) reverse decompiler.
//!
//! Standard: AudioCodes Debug Recording.

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};
use alloc::string::String;
use alloc::vec::Vec;

/// Attempts to dissect a `acdr` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_acdr(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 16 {
        return None;
    }
    let version = *payload.first()?;
    let timestamp = c_be_u32(payload, 1)?;
    let srcid = c_be_u16(payload, 5)?;
    let dstid = c_be_u16(payload, 7)?;
    let extradata = *payload.get(9)?;
    let tracepoint = *payload.get(10)?;
    let mediatype = *payload.get(11)?;
    let ploffset = c_be_u16(payload, 12)?;
    let channel = c_be_u16(payload, 14)?;

    let mut tokens = String::from("acdr");
    push_if(&mut tokens, "version", version, 0);
    push_if(&mut tokens, "timestamp", timestamp, 0);
    push_if(&mut tokens, "srcid", srcid, 0);
    push_if(&mut tokens, "dstid", dstid, 0);
    push_if(&mut tokens, "extradata", extradata, 0);
    push_if(&mut tokens, "tracepoint", tracepoint, 0);
    push_if(&mut tokens, "mediatype", mediatype, 0);
    push_if(&mut tokens, "ploffset", ploffset, 0);
    push_if(&mut tokens, "channel", channel, 0);

    let tail = payload.get(16..)?;
    if !(tail.len() == 10 && tail.iter().all(|&b| b == 0)) {
        push_bytes_if(&mut tokens, "tracebody", tail, &[]);
    }
    Some(ProtocolDissection {
        protocol: Protocol::Acdr,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
