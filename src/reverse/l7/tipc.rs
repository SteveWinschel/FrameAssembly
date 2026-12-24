//! Transparent Inter Process Communication (TIPC) (`tipc`) reverse decompiler.
//!
//! Standard: Linux TIPC v2 Protocol Specification (UDP 6118 & EtherType 0x88CA).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bool_if, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `tipc` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_tipc(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 24 {
        return None;
    }
    let word0 = c_be_u32(payload, 0)?;
    let tipcver = (word0 >> 29) as u8;
    if !matches!(tipcver, 1 | 2) {
        return None;
    }
    let user = ((word0 >> 25) & 0x0F) as u8;
    let hdrsize = ((word0 >> 21) & 0x0F) as u8;
    if hdrsize < 6 {
        return None;
    }
    let nonseq = ((word0 >> 20) & 1) != 0;
    let msgsz = word0 & 0x0001_FFFF;
    let hdr_bytes = usize::from(hdrsize) * 4;
    if payload.len() < hdr_bytes {
        return None;
    }

    let ackseq = c_be_u16(payload, 6)?;
    let linkseq = c_be_u16(payload, 10)?;
    let prevnode = c_be_u32(payload, 12)?;
    let origport = c_be_u32(payload, 16)?;
    let destport = c_be_u32(payload, 20)?;
    let end = (msgsz as usize).clamp(hdr_bytes, payload.len());
    let bodyhex = payload.get(hdr_bytes..end)?;

    let mut tokens = String::from("tipc");
    push_if(&mut tokens, "tipcver", tipcver, 2);
    push_if(&mut tokens, "user", user, 0);
    push_if(&mut tokens, "hdrsize", hdrsize, 6);
    push_bool_if(&mut tokens, "nonseq", nonseq, false);
    if msgsz != (hdr_bytes + bodyhex.len()) as u32 {
        push_if(&mut tokens, "msgsz", msgsz, 24);
    }
    push_if(&mut tokens, "ackseq", ackseq, 0);
    push_if(&mut tokens, "linkseq", linkseq, 0);
    push_if(&mut tokens, "prevnode", prevnode, 0);
    push_if(&mut tokens, "origport", origport, 0);
    push_if(&mut tokens, "destport", destport, 16_781_313);
    push_bytes_if(&mut tokens, "bodyhex", bodyhex, &[]);

    Some(ProtocolDissection {
        protocol: Protocol::Tipc,
        tokens,
        residual_payload: payload.get(end..)?.to_vec(),
        explicit_transport: None,
    })
}
