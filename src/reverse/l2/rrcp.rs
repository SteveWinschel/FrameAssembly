//! Realtek Remote Control Protocol (RRCP) (`rrcp`) reverse decompiler.
//!
//! Standard: OpenRRCP / Realtek RTL8324/8326 Spec.

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::{c_be_u16, c_be_u32, c_le_u16, push_bool_if};
use crate::reverse::{push_hex, push_if, push_mac_if};
use alloc::string::String;

/// Attempts to dissect a `rrcp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_rrcp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 18 || payload.first() != Some(&0x01) {
        return None;
    }
    let op_byte = *payload.get(1)?;
    let reply = (op_byte & 0x80) != 0;
    let opcode = op_byte & 0x7F;
    let authkey = c_be_u16(payload, 2)?;
    let mut tokens = String::from("rrcp");
    push_if(&mut tokens, "opcode", opcode, 0);
    push_bool_if(&mut tokens, "reply", reply, false);
    push_hex(&mut tokens, "authkey", u64::from(authkey), 0x2379, 4);
    if opcode == 0 {
        let downlink = *payload.get(4)?;
        let uplink = *payload.get(5)?;
        let um = payload.get(6..12)?;
        let uplinkmac = [um[0], um[1], um[2], um[3], um[4], um[5]];
        let chipid = c_be_u16(payload, 12)?;
        let vendorid = c_be_u32(payload, 14)?;
        push_if(&mut tokens, "downlink", downlink, 0);
        push_if(&mut tokens, "uplink", uplink, 0);
        push_mac_if(&mut tokens, "uplinkmac", uplinkmac, [0; 6]);
        push_hex(&mut tokens, "chipid", u64::from(chipid), 0, 4);
        push_hex(&mut tokens, "vendorid", u64::from(vendorid), 0, 8);
    } else {
        let regaddr = c_le_u16(payload, 4)?;
        let regdata = c_le_u16(payload, 6)?;
        push_hex(&mut tokens, "regaddr", u64::from(regaddr), 0, 4);
        push_hex(&mut tokens, "regdata", u64::from(regdata), 0, 4);
    }
    let consumed = 46usize.min(payload.len());
    Some(ProtocolDissection {
        protocol: Protocol::Rrcp,
        tokens,
        residual_payload: payload.get(consumed..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
