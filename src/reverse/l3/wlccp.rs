//! Cisco Wireless LAN Context Control Protocol (WLCCP) (`wlccp`) reverse decompiler.
//!
//! Standard: Cisco WLCCP (UDP 2887).

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::c_be_u16;
use crate::reverse::{push_hex, push_if, push_mac_if};
use alloc::string::String;

/// Attempts to dissect a `wlccp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_wlccp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 16 {
        return None;
    }
    let ver = *payload.first()?;
    let msgtype = *payload.get(1)?;
    let length = usize::from(c_be_u16(payload, 2)?);
    let flags = *payload.get(4)?;
    let hopcount = *payload.get(5)?;
    let seqno = c_be_u16(payload, 6)?;
    let sm = payload.get(8..14)?;
    let prio = *payload.get(14)?;
    let mut tokens = String::from("wlccp");
    push_hex(&mut tokens, "version", u64::from(ver), 0xC1, 2);
    push_if(&mut tokens, "msgtype", msgtype, 1);
    push_hex(&mut tokens, "flags", u64::from(flags), 0, 2);
    push_if(&mut tokens, "hopcount", hopcount, 0);
    push_if(&mut tokens, "seqno", seqno, 0);
    push_mac_if(
        &mut tokens,
        "srcaddr",
        [sm[0], sm[1], sm[2], sm[3], sm[4], sm[5]],
        [0; 6],
    );
    push_if(&mut tokens, "priority", prio, 0);
    let consumed = if length >= 24 && payload.len() >= 24 {
        let dm = payload.get(16..22)?;
        push_if(&mut tokens, "length", length as u16, 24);
        push_mac_if(
            &mut tokens,
            "dstaddr",
            [dm[0], dm[1], dm[2], dm[3], dm[4], dm[5]],
            [0; 6],
        );
        push_if(&mut tokens, "age", c_be_u16(payload, 22)?, 0);
        24usize
    } else {
        push_if(&mut tokens, "length", length as u16, 16);
        16usize
    };
    Some(ProtocolDissection {
        protocol: Protocol::Wlccp,
        tokens,
        residual_payload: payload.get(consumed..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
