//! DECnet Phase IV DNA Routing (`decdna`) reverse decompiler.
//!
//! Standard: DECnet Phase IV DNA Routing Spec (AA-X435A-TK).

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::{c_le_u16, push_bytes_if};
use crate::reverse::{push_hex, push_if};
use alloc::string::String;

/// Attempts to dissect a `decdna` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_decdna(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 15 {
        return None;
    }
    let length = c_le_u16(payload, 0)?;
    let msgflags = *payload.get(2)?;
    let ver = *payload.get(3)?;
    let eco = *payload.get(4)?;
    let usereco = *payload.get(5)?;
    let nodeid = payload.get(6..12)?;
    let iinfo = *payload.get(12)?;
    let blksize = c_le_u16(payload, 13)?;
    let priority = payload.get(15).copied().unwrap_or(0);
    let area = payload.get(16).copied().unwrap_or(0);
    let hellotimer = c_le_u16(payload, 17).unwrap_or(0);
    let mut tokens = String::from("decdna");
    push_if(&mut tokens, "length", length, 13);
    push_hex(&mut tokens, "msgflags", u64::from(msgflags), 0x0B, 2);
    push_if(&mut tokens, "version", ver, 2);
    push_if(&mut tokens, "eco", eco, 0);
    push_if(&mut tokens, "usereco", usereco, 0);
    push_bytes_if(
        &mut tokens,
        "nodeid",
        nodeid,
        &[0xAA, 0x00, 0x04, 0x00, 0x01, 0x04],
    );
    push_if(&mut tokens, "iinfo", iinfo, 2);
    push_if(&mut tokens, "blksize", blksize, 1498);
    if priority != 0 && priority != 64 {
        push_if(&mut tokens, "priority", priority, 64);
    }
    push_if(&mut tokens, "area", area, 0);
    if hellotimer != 0 && hellotimer != 15 {
        push_if(&mut tokens, "hellotimer", hellotimer, 15);
    }
    let consumed = 46usize.min(payload.len());
    Some(ProtocolDissection {
        protocol: Protocol::Decdna,
        tokens,
        residual_payload: payload.get(consumed..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
