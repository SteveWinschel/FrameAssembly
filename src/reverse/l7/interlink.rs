//! Interlink Protocol (`interlink`) reverse decompiler.
//!
//! Standard: Wireshark packet-interlink.c (magic 'IC' UDP framing).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_flag_if};
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect an `interlink` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_interlink(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 16
        || payload.get(0..2) != Some(b"IC")
        || payload.get(11..16) != Some(&[0u8; 5])
    {
        return None;
    }
    let version = c_be_u16(payload, 2)?;
    let cmd = c_be_u16(payload, 4)?;
    let seqnum = c_be_u16(payload, 6)?;
    let flags = *payload.get(8)?;
    if (flags & 0xFC) != 0 {
        return None;
    }
    let blocktype = *payload.get(9)?;
    let blockver = *payload.get(10)?;

    let mut out = String::from("interlink");
    push_if(&mut out, "version", version, 1);
    push_if(&mut out, "cmd", cmd, 1);
    push_if(&mut out, "seqnum", seqnum, 1);
    push_flag_if(&mut out, "reqack", (flags & 0x01) != 0);
    push_flag_if(&mut out, "incackport", (flags & 0x02) != 0);
    push_if(&mut out, "blocktype", blocktype, 0);
    push_if(&mut out, "blockver", blockver, 0);
    Some(sd(
        Protocol::Interlink,
        out,
        payload.get(16..).unwrap_or(&[]).to_vec(),
    ))
}
