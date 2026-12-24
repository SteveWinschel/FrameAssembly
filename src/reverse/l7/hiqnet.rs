//! Harman HiQnet Control (`hiqnet`) reverse decompiler.
//!
//! Standard: HARMAN HiQnet Protocol.

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bytes_if, push_flag_if};
use crate::reverse::{ProtocolDissection, push_if};
use alloc::string::String;
use alloc::vec::Vec;

/// Attempts to dissect a `hiqnet` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_hiqnet(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 25 {
        return None;
    }
    let version = *payload.first()?;
    if (version != 1 && version != 2) || payload.get(1) != Some(&25) {
        return None;
    }
    let total = usize::try_from(c_be_u32(payload, 2)?).ok()?;
    if total < 25 || total > payload.len() {
        return None;
    }
    let src = payload.get(6..12)?;
    let dst = payload.get(12..18)?;
    let msgid = c_be_u16(payload, 18)?;
    let flags = c_be_u16(payload, 20)?;
    let hops = *payload.get(22)?;
    let seqnum = c_be_u16(payload, 23)?;

    let mut tokens = String::from("hiqnet");
    match msgid {
        0x0008 => {}
        0x0000 => push_flag_if(&mut tokens, "discoinfo", true),
        0x0004 => push_flag_if(&mut tokens, "reqaddr", true),
        0x0100 => push_flag_if(&mut tokens, "multiparamset", true),
        0x0103 => push_flag_if(&mut tokens, "multiparamget", true),
        other => push_if(&mut tokens, "msgid", other, 0x0008),
    }
    push_if(&mut tokens, "version", version, 2);
    push_if(&mut tokens, "flags", flags, 0);
    push_if(&mut tokens, "hops", hops, 5);
    push_if(&mut tokens, "seqnum", seqnum, 1);
    push_bytes_if(
        &mut tokens,
        "srcaddr",
        src,
        &[0x00, 0x01, 0x00, 0x00, 0x00, 0x01],
    );
    push_bytes_if(
        &mut tokens,
        "dstaddr",
        dst,
        &[0x00, 0x02, 0x00, 0x00, 0x00, 0x01],
    );
    let tail = payload.get(25..total)?;
    if !(tail.len() == 12 && tail.iter().all(|&b| b == 0)) {
        push_bytes_if(&mut tokens, "body", tail, &[]);
    }
    Some(ProtocolDissection {
        protocol: Protocol::Hiqnet,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
