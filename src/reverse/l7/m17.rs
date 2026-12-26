//! M17 Amateur Radio Digital Voice (`m17`) reverse decompiler.
//!
//! Standard: M17 Protocol Specification v1.0 (<https://spec.m17project.org/>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::builders::l7::m17::{DEFAULT_AUDIO, DEFAULT_LICH_DST, DEFAULT_LICH_SRC, crc16_m17};
use crate::reverse::carriers::{c_be_u16, push_bytes_if};
use crate::reverse::l7::is_printable_ascii_str;
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Attempts to dissect a `m17` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_m17(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 54 {
        return None;
    }
    let header = payload.get(..52)?;
    let wire_crc = c_be_u16(payload, 52)?;
    let magic_bytes = payload.get(..4)?;
    let magic = is_printable_ascii_str(magic_bytes)?;
    let crc_ok = crc16_m17(header) == wire_crc;
    if magic != "M17 " && !crc_ok {
        return None;
    }
    if payload.get(20..34)? != [0u8; 14] {
        return None;
    }
    let streamid = c_be_u16(payload, 4)?;
    let lichdst = payload.get(6..12)?;
    let lichsrc = payload.get(12..18)?;
    let typefield = c_be_u16(payload, 18)?;
    let framenum = c_be_u16(payload, 34)?;
    let audio = payload.get(36..52)?;
    let mut t = String::from("m17");
    push_str_if(&mut t, "magic", magic, "M17 ");
    push_if(&mut t, "streamid", streamid, 0x1234);
    push_bytes_if(&mut t, "lichdst", lichdst, &DEFAULT_LICH_DST);
    push_bytes_if(&mut t, "lichsrc", lichsrc, &DEFAULT_LICH_SRC);
    push_if(&mut t, "typefield", typefield, 5);
    push_if(&mut t, "framenum", framenum, 0);
    push_bytes_if(&mut t, "audio", audio, &DEFAULT_AUDIO);
    Some(sd(Protocol::M17, t, payload.get(54..)?.to_vec()))
}
