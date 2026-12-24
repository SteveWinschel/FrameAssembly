//! IEEE 802.1ak/802.1Q Multiple VLAN Registration Protocol (`mvrp`) reverse decompiler.
//!
//! Standard: IEEE 802.1ak-2007 / IEEE 802.1Q.

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::{c_be_u16, push_bool_if};
use crate::reverse::push_if;
use alloc::string::String;

/// Attempts to dissect a `mvrp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_mvrp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 12 {
        return None;
    }
    let version = *payload.first()?;
    let attrtype = *payload.get(1)?;
    let attrlen = *payload.get(2)?;
    let vh = c_be_u16(payload, 3)?;
    let leaveall = ((vh >> 13) & 0x07) as u8;
    let numvals = vh & 0x1FFF;
    let firstvid = c_be_u16(payload, 5)?;
    let packed = *payload.get(7)?;
    let e1 = packed / 36;
    let e2 = (packed % 36) / 6;
    let e3 = packed % 6;
    let mut pos = 10usize;
    let mut multimsg = false;
    if payload.len() >= pos + 9
        && payload.get(pos) == Some(&attrtype)
        && payload.get(pos + 1) == Some(&attrlen)
    {
        multimsg = true;
        pos += 9;
    }
    let endmark = c_be_u16(payload, pos).unwrap_or(0);
    let consumed = (pos + 2).min(payload.len());
    let mut tokens = String::from("mvrp");
    push_if(&mut tokens, "version", version, 0);
    push_if(&mut tokens, "attrtype", attrtype, 1);
    push_if(&mut tokens, "attrlen", attrlen, 2);
    push_if(&mut tokens, "leaveall", leaveall, 0);
    push_if(&mut tokens, "numvals", numvals, 1);
    push_if(&mut tokens, "firstvid", firstvid, 100);
    push_if(&mut tokens, "event1", e1, 1);
    push_if(&mut tokens, "event2", e2, 0);
    push_if(&mut tokens, "event3", e3, 0);
    push_bool_if(&mut tokens, "multimsg", multimsg, false);
    push_if(&mut tokens, "endmark", endmark, 0);
    Some(ProtocolDissection {
        protocol: Protocol::Mvrp,
        tokens,
        residual_payload: payload.get(consumed..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
