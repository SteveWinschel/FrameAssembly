//! IEEE 802.1ak/802.1Q Multiple MAC Registration Protocol (`mmrp`) reverse decompiler.
//!
//! Standard: IEEE 802.1ak-2007 / IEEE 802.1Q.

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::c_be_u16;
use crate::reverse::{push_if, push_mac_if};
use alloc::string::String;

/// Attempts to dissect a `mmrp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_mmrp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 11 {
        return None;
    }
    let version = *payload.first()?;
    let attrtype = *payload.get(1)?;
    let attrlen = *payload.get(2)?;
    let vh = c_be_u16(payload, 3)?;
    let leaveall = ((vh >> 13) & 0x07) as u8;
    let numvals = vh & 0x1FFF;
    let (service, mac, next) = if attrtype == 2 || attrlen == 6 {
        let m = payload.get(5..11)?;
        (1u8, [m[0], m[1], m[2], m[3], m[4], m[5]], 11usize)
    } else {
        (
            *payload.get(5)?,
            [0x01, 0x00, 0x5E, 0x00, 0x00, 0x01],
            6usize,
        )
    };
    let packed = *payload.get(next)?;
    let e1 = packed / 36;
    let e2 = (packed % 36) / 6;
    let e3 = packed % 6;
    let endmark = c_be_u16(payload, next + 3).unwrap_or(0);
    let consumed = (next + 5).min(payload.len());
    let mut tokens = String::from("mmrp");
    push_if(&mut tokens, "version", version, 0);
    push_if(&mut tokens, "attrtype", attrtype, 1);
    push_if(
        &mut tokens,
        "attrlen",
        attrlen,
        if attrtype == 2 { 6 } else { 1 },
    );
    push_if(&mut tokens, "leaveall", leaveall, 0);
    push_if(&mut tokens, "numvals", numvals, 1);
    if attrtype == 2 || attrlen == 6 {
        push_mac_if(
            &mut tokens,
            "macaddr",
            mac,
            [0x01, 0x00, 0x5E, 0x00, 0x00, 0x01],
        );
    } else {
        push_if(&mut tokens, "service", service, 1);
    }
    push_if(&mut tokens, "event1", e1, 1);
    push_if(&mut tokens, "event2", e2, 0);
    push_if(&mut tokens, "event3", e3, 0);
    push_if(&mut tokens, "endmark", endmark, 0);
    Some(ProtocolDissection {
        protocol: Protocol::Mmrp,
        tokens,
        residual_payload: payload.get(consumed..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
