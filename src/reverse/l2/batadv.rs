//! B.A.T.M.A.N. Advanced Layer 2 Mesh (BATADV) (`batadv`) reverse decompiler.
//!
//! Standard: Open-Mesh batman-adv Packet Format v15 (Linux kernel).

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::{c_be_u16, c_be_u32};
use crate::reverse::{push_if, push_mac_if};
use alloc::string::String;

/// Attempts to dissect a `batadv` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_batadv(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 24 {
        return None;
    }
    let pkttype = *payload.first()?;
    let ver = *payload.get(1)?;
    let batttl = *payload.get(2)?;
    let flags = *payload.get(3)?;
    let seqno = c_be_u32(payload, 4)?;
    let o = payload.get(8..14)?;
    let p = payload.get(14..20)?;
    let orig = [o[0], o[1], o[2], o[3], o[4], o[5]];
    let prev = [p[0], p[1], p[2], p[3], p[4], p[5]];
    let res = *payload.get(20)?;
    let tq = *payload.get(21)?;
    let tvlvlen = c_be_u16(payload, 22)?;
    let consumed = 24usize
        .checked_add(usize::from(tvlvlen))?
        .min(payload.len());
    let mut tokens = String::from("batadv");
    push_if(&mut tokens, "pkttype", pkttype, 0);
    push_if(&mut tokens, "version", ver, 15);
    push_if(&mut tokens, "batttl", batttl, 50);
    push_if(&mut tokens, "flags", flags, 0);
    push_if(&mut tokens, "seqno", seqno, 1);
    push_mac_if(
        &mut tokens,
        "orig",
        orig,
        [0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB],
    );
    push_mac_if(
        &mut tokens,
        "prevsender",
        prev,
        [0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB],
    );
    push_if(&mut tokens, "reserved", res, 0);
    push_if(&mut tokens, "tq", tq, 255);
    push_if(&mut tokens, "tvlvlen", tvlvlen, 0);
    Some(ProtocolDissection {
        protocol: Protocol::Batadv,
        tokens,
        residual_payload: payload.get(consumed..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
