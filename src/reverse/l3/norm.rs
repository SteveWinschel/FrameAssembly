//! NACK-Oriented Reliable Multicast (NORM) (`norm`) reverse decompiler.
//!
//! Standard: RFC 5740 (NACK-Oriented Reliable Multicast Protocol).

use alloc::string::{String, ToString};
use core::net::Ipv4Addr;

use crate::ast::Protocol;
use crate::reverse::carriers::c_be_u16;
use crate::reverse::{ProtocolDissection, push_if, push_str_if};

/// Attempts to dissect a `norm` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_norm(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 18 {
        return None;
    }
    let b0 = *payload.first()?;
    let version = (b0 >> 4) & 0x0F;
    let msgtype = b0 & 0x0F;
    if version != 1 || !(1..=6).contains(&msgtype) {
        return None;
    }
    let hlen = *payload.get(1)?;
    let sequence = c_be_u16(payload, 2)?;
    let sid_b: [u8; 4] = payload.get(4..8)?.try_into().ok()?;
    let sid = Ipv4Addr::from(sid_b).to_string();
    let instanceid = c_be_u16(payload, 8)?;
    let grtt = *payload.get(10)?;
    let backoff = *payload.get(11)?;
    let gsize = *payload.get(12)?;
    let flags = *payload.get(13)?;
    let objtid = c_be_u16(payload, 14)?;
    let mut tokens = String::from("norm");
    push_if(&mut tokens, "msgtype", msgtype, 1);
    push_if(&mut tokens, "hlen", hlen, 4);
    push_if(&mut tokens, "sequence", sequence, 1);
    push_str_if(&mut tokens, "sourceid", &sid, "10.0.0.1");
    push_if(&mut tokens, "instanceid", instanceid, 0);
    push_if(&mut tokens, "grtt", grtt, 0);
    push_if(&mut tokens, "backoff", backoff, 0);
    push_if(&mut tokens, "gsize", gsize, 0);
    push_if(&mut tokens, "flags", flags, 0);
    push_if(&mut tokens, "objtid", objtid, 0);
    Some(ProtocolDissection {
        protocol: Protocol::Norm,
        tokens,
        residual_payload: payload.get(18..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
