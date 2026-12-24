//! Banyan VINES IP (`vinesip`) reverse decompiler.
//!
//! Standard: Banyan VINES Protocol Definition (000605-000).

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::{c_be_u16, c_be_u32};
use crate::reverse::{push_hex, push_if};
use alloc::string::String;

/// Attempts to dissect a `vinesip` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_vinesip(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 18 {
        return None;
    }
    let checksum = c_be_u16(payload, 0)?;
    let length = c_be_u16(payload, 2)?;
    let tctrl = *payload.get(4)?;
    let protocol = *payload.get(5)?;
    let dstnet = c_be_u32(payload, 6)?;
    let dstsub = c_be_u16(payload, 10)?;
    let srcnet = c_be_u32(payload, 12)?;
    let srcsub = c_be_u16(payload, 16)?;
    let mut tokens = String::from("vinesip");
    push_hex(&mut tokens, "checksum", u64::from(checksum), 0xFFFF, 4);
    push_if(&mut tokens, "length", length, 18);
    push_if(&mut tokens, "tctrl", tctrl, 0);
    push_if(&mut tokens, "protocol", protocol, 1);
    push_if(&mut tokens, "dstnet", dstnet, 1);
    push_if(&mut tokens, "dstsub", dstsub, 1);
    push_if(&mut tokens, "srcnet", srcnet, 1);
    push_if(&mut tokens, "srcsub", srcsub, 2);
    Some(ProtocolDissection {
        protocol: Protocol::Vinesip,
        tokens,
        residual_payload: payload.get(18..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
