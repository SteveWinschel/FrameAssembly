//! B.A.T.M.A.N. Layer 3 Mesh Routing (`batman`) reverse decompiler.
//!
//! Standard: draft-wunderlich-openmesh-manet-routing-00 (UDP 4305).

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::c_be_u16;
use crate::reverse::{push_hex, push_if, push_ip_if};
use alloc::string::String;
use core::net::Ipv4Addr;

/// Attempts to dissect a `batman` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_batman(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 18 {
        return None;
    }
    let ver = *payload.first()?;
    let flags = *payload.get(1)?;
    let batttl = *payload.get(2)?;
    let gwflags = *payload.get(3)?;
    let seqno = c_be_u16(payload, 4)?;
    let gwport = c_be_u16(payload, 6)?;
    let orig = Ipv4Addr::new(
        *payload.get(8)?,
        *payload.get(9)?,
        *payload.get(10)?,
        *payload.get(11)?,
    );
    let oldorig = Ipv4Addr::new(
        *payload.get(12)?,
        *payload.get(13)?,
        *payload.get(14)?,
        *payload.get(15)?,
    );
    let tq = *payload.get(16)?;
    let hnacount = *payload.get(17)?;
    let mut tokens = String::from("batman");
    push_if(&mut tokens, "version", ver, 3);
    push_hex(&mut tokens, "flags", u64::from(flags), 0, 2);
    push_if(&mut tokens, "batttl", batttl, 50);
    push_if(&mut tokens, "gwflags", gwflags, 0);
    push_if(&mut tokens, "seqno", seqno, 1);
    push_if(&mut tokens, "gwport", gwport, 0);
    push_ip_if(&mut tokens, "orig", orig, Ipv4Addr::new(10, 0, 0, 1));
    push_ip_if(&mut tokens, "oldorig", oldorig, Ipv4Addr::new(10, 0, 0, 1));
    push_if(&mut tokens, "tq", tq, 255);
    let mut consumed = 18usize;
    if hnacount >= 1 && payload.len() >= 23 {
        let hnaip = Ipv4Addr::new(
            *payload.get(18)?,
            *payload.get(19)?,
            *payload.get(20)?,
            *payload.get(21)?,
        );
        let hnamask = *payload.get(22)?;
        push_if(&mut tokens, "hnacount", hnacount, 1);
        push_ip_if(&mut tokens, "hnaip", hnaip, Ipv4Addr::UNSPECIFIED);
        push_if(&mut tokens, "hnamask", hnamask, 24);
        consumed = 23;
    } else {
        push_if(&mut tokens, "hnacount", hnacount, 0);
    }
    Some(ProtocolDissection {
        protocol: Protocol::Batman,
        tokens,
        residual_payload: payload.get(consumed..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
