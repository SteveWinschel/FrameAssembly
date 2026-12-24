//! Cisco Boardwalk Fibre Channel Encapsulation (`brdwlk`) reverse decompiler.
//!
//! Standard: Cisco Boardwalk Header Format (0x88AE).

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::c_be_u16;
use crate::reverse::{push_hex, push_if};
use alloc::string::String;

/// Attempts to dissect a `brdwlk` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_brdwlk(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 48 {
        return None;
    }
    let ver = *payload.first()?;
    let flags = *payload.get(1)?;
    let vsan = c_be_u16(payload, 2)? & 0x0FFF;
    let sof = *payload.get(4)?;
    let eof = *payload.get(5)?;
    let rctl = *payload.get(8)?;
    let did = (u32::from(*payload.get(9)?) << 16)
        | (u32::from(*payload.get(10)?) << 8)
        | u32::from(*payload.get(11)?);
    let sid = (u32::from(*payload.get(13)?) << 16)
        | (u32::from(*payload.get(14)?) << 8)
        | u32::from(*payload.get(15)?);
    let fctype = *payload.get(16)?;
    let oxid = c_be_u16(payload, 24)?;
    let rxid = c_be_u16(payload, 26)?;
    let mut tokens = String::from("brdwlk");
    push_if(&mut tokens, "version", ver, 1);
    push_if(&mut tokens, "flags", flags, 0);
    if vsan != 0 && vsan != 1 {
        push_if(&mut tokens, "vsan", vsan, 1);
    }
    if sof != 0 && sof != 0x2E {
        push_hex(&mut tokens, "sof", u64::from(sof), 0x2E, 2);
    }
    if eof != 0 && eof != 0x41 {
        push_hex(&mut tokens, "eof", u64::from(eof), 0x41, 2);
    }
    push_hex(&mut tokens, "rctl", u64::from(rctl), 0x22, 2);
    push_hex(&mut tokens, "did", u64::from(did), 1, 6);
    push_hex(&mut tokens, "sid", u64::from(sid), 2, 6);
    push_if(&mut tokens, "fctype", fctype, 8);
    push_if(&mut tokens, "oxid", oxid, 1);
    if rxid != 0 && rxid != 0xFFFF {
        push_hex(&mut tokens, "rxid", u64::from(rxid), 0xFFFF, 4);
    }
    Some(ProtocolDissection {
        protocol: Protocol::Brdwlk,
        tokens,
        residual_payload: payload.get(48..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
