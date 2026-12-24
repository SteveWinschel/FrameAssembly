//! ITU-T T.125 Multipoint Communication Service (MCS) (`t125`) reverse decompiler.
//!
//! Standard: ITU-T T.125 / MS-RDPBCGR.

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::c_be_u16;
use crate::reverse::{ProtocolDissection, push_if};

/// T.124 GCC object key marker excluded so `t124` wins over `t125`.
const T124_KEY: &[u8] = b"\x00\x14\x7c\x00\x01";

/// Attempts to dissect a `t125` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_t125(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 16
        || payload.get(..2) != Some(&[0x03, 0x00])
        || payload.get(4..9) != Some(&[0x02, 0xF0, 0x80, 0x7F, 0x65])
        || payload.windows(T124_KEY.len()).any(|w| w == T124_KEY)
    {
        return None;
    }
    let tpkt_len = usize::from(c_be_u16(payload, 2)?);
    if tpkt_len < 16 || tpkt_len > payload.len() {
        return None;
    }
    let body = payload.get(..tpkt_len)?;
    if body.get(10..12) != Some(&[0x04, 0x01]) || body.get(13..15) != Some(&[0x04, 0x01]) {
        return None;
    }
    let callingdom = *body.get(12)?;
    let calleddom = *body.get(15)?;

    let mut tokens = String::from("t125");
    push_if(&mut tokens, "callingdom", callingdom, 1);
    push_if(&mut tokens, "calleddom", calleddom, 1);

    Some(ProtocolDissection {
        protocol: Protocol::T125,
        tokens,
        residual_payload: payload.get(tpkt_len..)?.to_vec(),
        explicit_transport: None,
    })
}
