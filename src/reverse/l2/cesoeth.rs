//! MEF 8 Circuit Emulation Service over Ethernet (CESoETH) (`cesoeth`) reverse decompiler.
//!
//! Standard: MEF 8 Implementation Agreement.

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bool_if, push_bytes_if};
use crate::reverse::push_if;
use alloc::string::String;

/// Attempts to dissect a `cesoeth` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_cesoeth(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::cesoeth::DEFAULT_BODY;
    if payload.len() >= def.len() && payload.get(..def.len()) == Some(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Cesoeth,
            tokens: String::from("cesoeth"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    if payload.len() < 10 {
        return None;
    }
    let ecid_word = c_be_u32(payload, 0)?;
    let ecid = (ecid_word >> 12) & 0x000F_FFFF;
    let res = (ecid_word & 0x0FFF) as u16;
    let cw0 = *payload.get(4)?;
    let lbit = (cw0 & 0x08) != 0;
    let rbit = (cw0 & 0x04) != 0;
    let mbit = cw0 & 0x03;
    let cw1 = *payload.get(5)?;
    let frg = (cw1 >> 6) & 0x03;
    let cwlen = cw1 & 0x3F;
    let cwseq = c_be_u16(payload, 6)?;
    let paylen = c_be_u16(payload, 8)?;
    let pat = payload.get(10..10usize.checked_add(usize::from(paylen))?)?;
    let consumed = 10 + usize::from(paylen);
    let mut tokens = String::from("cesoeth");
    push_if(&mut tokens, "ecid", ecid, 1);
    push_if(&mut tokens, "reserved", res, 0);
    push_bool_if(&mut tokens, "lbit", lbit, false);
    push_bool_if(&mut tokens, "rbit", rbit, false);
    push_if(&mut tokens, "mbit", mbit, 0);
    push_if(&mut tokens, "frg", frg, 0);
    push_if(&mut tokens, "cwlen", cwlen, 4);
    push_if(&mut tokens, "cwseq", cwseq, 0);
    push_if(&mut tokens, "paylen", paylen, 4);
    push_bytes_if(&mut tokens, "pattern", pat, &[0xAA, 0xAA, 0xAA, 0xAA]);
    Some(ProtocolDissection {
        protocol: Protocol::Cesoeth,
        tokens,
        residual_payload: payload.get(consumed..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
