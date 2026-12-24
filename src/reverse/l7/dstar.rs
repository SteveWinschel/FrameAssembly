//! D-STAR DSVT Voice/Data Stream (`dstar`) reverse decompiler.
//!
//! Standard: DExtra / DSVT Amateur Radio Spec (<https://www.dstarinfo.com/>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::c_be_u16;
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Attempts to dissect a `dstar` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_dstar(payload: &[u8]) -> Option<ProtocolDissection> {
    if !matches!(payload.len(), 27 | 56) || payload.get(0..4) != Some(b"DSVT") {
        return None;
    }
    let config = payload[4];
    let streamid = c_be_u16(payload, 12)?;
    let pktid = payload[14];
    let mut t = String::from("dstar");
    push_if(&mut t, "config", config, 0x10);
    push_if(&mut t, "streamid", streamid, 0x1234);
    if config == 0x20 {
        push_if(&mut t, "pktid", pktid, 0);
    } else if payload.len() == 56 {
        push_if(&mut t, "pktid", pktid, 0x80);
        push_str_if(
            &mut t,
            "rptr2",
            core::str::from_utf8(payload.get(18..26)?).ok()?,
            "REF001CL",
        );
        push_str_if(
            &mut t,
            "rptr1",
            core::str::from_utf8(payload.get(26..34)?).ok()?,
            "REF001 G",
        );
        push_str_if(
            &mut t,
            "yourcall",
            core::str::from_utf8(payload.get(34..42)?).ok()?,
            "CQCQCQ  ",
        );
        push_str_if(
            &mut t,
            "mycall",
            core::str::from_utf8(payload.get(42..50)?).ok()?,
            "N0CALL  ",
        );
        push_str_if(
            &mut t,
            "suffix",
            core::str::from_utf8(payload.get(50..54)?).ok()?,
            "DSTR",
        );
    }
    Some(sd(Protocol::Dstar, t, alloc::vec::Vec::new()))
}
