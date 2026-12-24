//! Mitsubishi Seamless Message Protocol (SLMP) (`slmp`) reverse decompiler.
//!
//! Standard: Mitsubishi CC-Link IE / SLMP 3E Binary (EtherType 0x88D1 / TCP+UDP 5007).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_le_u16};
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `slmp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_slmp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 15 {
        return None;
    }
    let subheader = c_be_u16(payload, 0)?;
    if !matches!(subheader, 0x5000 | 0xD000) {
        return None;
    }
    let netno = *payload.get(2)?;
    let plcno = *payload.get(3)?;
    let iomodule = c_le_u16(payload, 4)?;
    let stationno = *payload.get(6)?;
    let dlen = c_le_u16(payload, 7)?;
    let timer = c_le_u16(payload, 9)?;
    let cmd = c_le_u16(payload, 11)?;
    let subcmd = c_le_u16(payload, 13)?;
    let mut tokens = String::from("slmp");
    push_if(&mut tokens, "subheader", subheader, 0x5000);
    push_if(&mut tokens, "netno", netno, 0);
    push_if(&mut tokens, "plcno", plcno, 0xFF);
    push_if(&mut tokens, "iomodule", iomodule, 0x03FF);
    push_if(&mut tokens, "stationno", stationno, 0);
    push_if(&mut tokens, "dlen", dlen, 12);
    push_if(&mut tokens, "timer", timer, 16);
    push_if(&mut tokens, "cmd", cmd, 0x0401);
    push_if(&mut tokens, "subcmd", subcmd, 0);
    let resid_start = if payload.len() >= 46 && payload.get(15..46) == Some(&[0u8; 31]) {
        46usize
    } else {
        15usize
    };
    Some(ProtocolDissection {
        protocol: Protocol::Slmp,
        tokens,
        residual_payload: payload.get(resid_start..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
