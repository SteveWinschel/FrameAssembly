//! RFC 5444 PacketBB (MANET Generalized Packet/Message Format) (`packetbb`) reverse decompiler.
//!
//! Standard: RFC 5444 (UDP `269`).

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bool_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};
use alloc::string::{String, ToString};
use core::net::Ipv4Addr;

/// Formats a PacketBB message type byte.
fn msgtype_name(val: u8) -> String {
    match val {
        0 => String::from("hello"),
        1 => String::from("tc"),
        other => other.to_string(),
    }
}

/// Attempts to dissect a `packetbb` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_packetbb(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 5 || payload.first().is_none_or(|b| (b >> 4) != 0) {
        return None;
    }
    let b0 = *payload.first()?;
    let version = (b0 >> 4) & 0x0F;
    let pktflags = b0 & 0x0F;
    let hasseq = (pktflags & 0x08) != 0;
    let mut pos = 1usize;
    let mut pktseq = 1u16;
    if hasseq {
        pktseq = c_be_u16(payload, pos)?;
        pos += 2;
    }
    let msgtype = *payload.get(pos)?;
    let b_mf = *payload.get(pos + 1)?;
    let msgflags = b_mf & 0xF0;
    let addrlen = b_mf & 0x0F;
    let msg_size = usize::from(c_be_u16(payload, pos + 2)?);
    let msg_end = pos.checked_add(msg_size)?;
    if msg_size < 6 || msg_end > payload.len() {
        return None;
    }
    let mut cur = pos + 4;
    let hasorigin = (msgflags & 0x80) != 0;
    let mut origin_str = None;
    if hasorigin {
        let ipb: [u8; 4] = payload.get(cur..cur + 4)?.try_into().ok()?;
        origin_str = Some(Ipv4Addr::from(ipb).to_string());
        cur += 4;
    }
    let tlvlen = c_be_u16(payload, cur)?;

    let mut t = String::from("packetbb");
    push_if(&mut t, "version", version, 0);
    push_if(&mut t, "pktflags", pktflags & 0x07, 0);
    push_bool_if(&mut t, "hasseq", hasseq, false);
    if hasseq {
        push_if(&mut t, "pktseq", pktseq, 1);
    }
    let mn = msgtype_name(msgtype);
    push_str_if(&mut t, "msgtype", &mn, "tc");
    push_if(&mut t, "msgflags", msgflags & 0x70, 0);
    push_if(&mut t, "addrlen", addrlen, if hasorigin { 3 } else { 0 });
    push_bool_if(&mut t, "hasorigin", hasorigin, false);
    if let Some(os) = origin_str {
        push_str_if(&mut t, "originip", &os, "10.0.0.1");
    }
    push_if(&mut t, "tlvlen", tlvlen, 0);

    Some(sd(
        Protocol::Packetbb,
        t,
        payload.get(msg_end..).unwrap_or(&[]).to_vec(),
    ))
}
