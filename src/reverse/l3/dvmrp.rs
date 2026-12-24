//! Distance Vector Multicast Routing Protocol (DVMRP) (`dvmrp`) reverse decompiler.
//!
//! Standard: RFC 1075 / draft-ietf-idmr-dvmrp-v3.

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::{c_be_u16, c_be_u32};
use crate::reverse::{push_hex, push_if, push_ip_if};
use alloc::string::String;
use core::net::Ipv4Addr;

/// Attempts to dissect a `dvmrp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_dvmrp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 12 || payload.first() != Some(&0x13) {
        return None;
    }
    let code = *payload.get(1)?;
    let wire_csum = c_be_u16(payload, 2)?;
    let caps = *payload.get(4)?;
    let minor = *payload.get(5)?;
    let major = *payload.get(7)?;
    let genid = c_be_u32(payload, 8)?;
    let mut tokens = String::from("dvmrp");
    push_if(&mut tokens, "code", code, 1);
    let mut copy = payload.to_vec();
    if let Some(c) = copy.get_mut(2..4) {
        c.copy_from_slice(&[0, 0]);
    }
    let expected = crate::builders::carriers::internet_checksum(&copy);
    if wire_csum != expected {
        push_hex(
            &mut tokens,
            "checksum",
            u64::from(wire_csum),
            u64::from(expected),
            4,
        );
    }
    push_if(&mut tokens, "capabilities", caps, 0);
    push_if(&mut tokens, "minorver", minor, 255);
    push_if(&mut tokens, "majorver", major, 3);
    push_if(&mut tokens, "genid", genid, 1);
    let mut consumed = 12usize;
    let looks_like_ip = payload
        .get(12)
        .is_some_and(|&o| matches!(o, 0 | 10 | 127 | 172 | 192 | 224..=239));
    if payload.len() >= 16 && (code == 7 || code == 8 || code == 9 || looks_like_ip) {
        let g = Ipv4Addr::new(
            *payload.get(12)?,
            *payload.get(13)?,
            *payload.get(14)?,
            *payload.get(15)?,
        );
        push_ip_if(&mut tokens, "group", g, Ipv4Addr::UNSPECIFIED);
        consumed = 16;
        if payload.len() >= 20 {
            let s = Ipv4Addr::new(
                *payload.get(16)?,
                *payload.get(17)?,
                *payload.get(18)?,
                *payload.get(19)?,
            );
            push_ip_if(&mut tokens, "source", s, Ipv4Addr::UNSPECIFIED);
            consumed = 20;
        }
    }
    Some(ProtocolDissection {
        protocol: Protocol::Dvmrp,
        tokens,
        residual_payload: payload.get(consumed..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
