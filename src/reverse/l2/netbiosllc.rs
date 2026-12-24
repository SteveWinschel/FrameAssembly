//! NetBIOS Frames Protocol (NBF) over LLC (SAP 0xF0) (`netbiosllc`) reverse decompiler.
//!
//! Standard: IBM NetBIOS Frames / RFC 1001/1002 precursor (DSAP/SSAP 0xF0).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_le_u16};
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Trims trailing NUL bytes from a fixed 16-byte NetBIOS name field.
fn decode_netbios_name(raw: &[u8]) -> Option<&str> {
    let end = raw.iter().rposition(|&b| b != 0).map_or(0, |idx| idx + 1);
    core::str::from_utf8(raw.get(..end)?).ok()
}

/// Attempts to dissect a `netbiosllc` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_netbiosllc(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::netbiosllc::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(sd(
            Protocol::Netbiosllc,
            String::from("netbiosllc"),
            payload.get(def.len()..).unwrap_or(&[]).to_vec(),
        ));
    }
    if payload.len() < 47 || payload.get(..3)? != [0xF0, 0xF0, 0x03] {
        return None;
    }
    let delim = c_be_u16(payload, 5)?;
    let destname = decode_netbios_name(payload.get(15..31)?)?;
    let srcname = decode_netbios_name(payload.get(31..47)?)?;
    let mut tokens = String::from("netbiosllc");
    push_if(&mut tokens, "nblen", c_le_u16(payload, 3)?, 44);
    push_if(&mut tokens, "delim", delim, 0xFFEF);
    push_if(&mut tokens, "nbcmd", *payload.get(7)?, 10);
    push_if(&mut tokens, "optdata1", *payload.get(8)?, 0);
    push_if(&mut tokens, "optdata2", c_le_u16(payload, 9)?, 0);
    push_if(&mut tokens, "nbxmit", c_le_u16(payload, 11)?, 0);
    push_if(&mut tokens, "nbrsp", c_le_u16(payload, 13)?, 0);
    push_str_if(&mut tokens, "destname", destname, "");
    push_str_if(&mut tokens, "srcname", srcname, "");
    Some(sd(
        Protocol::Netbiosllc,
        tokens,
        payload.get(def.len()..).unwrap_or(&[]).to_vec(),
    ))
}
