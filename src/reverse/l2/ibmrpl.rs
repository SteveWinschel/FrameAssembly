//! IBM Remote Program Load (RPL) (`ibmrpl`) reverse decompiler.
//!
//! Standard: IBM RPL Specification (LLC DSAP/SSAP 0xFC).

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::{c_be_u16, c_be_u32};
use crate::reverse::push_if;
use alloc::string::String;

/// Attempts to dissect a `ibmrpl` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ibmrpl(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 11 || payload.get(..3) != Some(&[0xFC, 0xFC, 0x03]) {
        return None;
    }
    let length = usize::from(c_be_u16(payload, 3)?);
    let cmd = c_be_u16(payload, 5)?;
    let corr = c_be_u32(payload, 7)?;
    let mut tokens = String::from("ibmrpl");
    push_if(&mut tokens, "cmd", cmd, 1);
    push_if(&mut tokens, "correlator", corr, 0);
    let mut consumed = 11usize;
    if length >= 16 && payload.len() >= 19 {
        push_if(&mut tokens, "respcorrelator", c_be_u32(payload, 11)?, 0);
        push_if(&mut tokens, "maxframe", c_be_u16(payload, 15)?, 1492);
        push_if(&mut tokens, "connclass", c_be_u16(payload, 17)?, 0);
        consumed = 19;
    }
    push_if(&mut tokens, "length", length as u16, (consumed - 3) as u16);
    Some(ProtocolDissection {
        protocol: Protocol::Ibmrpl,
        tokens,
        residual_payload: payload.get(consumed..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
