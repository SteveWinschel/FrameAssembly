//! ENTTEC DMX-over-Ethernet (ESP) (`enttec`) reverse decompiler.
//!
//! Standard: ENTTEC Ethernet Serial Protocol (UDP `3333`).

use crate::ast::Protocol;
use crate::reverse::carriers::c_be_u16;
use crate::reverse::{
    ProtocolDissection, bytes_to_hex_lower, format_mac_lower, push_if, push_str_if, sd,
};
use alloc::string::{String, ToString};
use core::fmt::Write as _;

/// Default DMX512 channel bytes (`ff804000`).
const DEFAULT_DMX: &[u8] = &[0xFF, 0x80, 0x40, 0x00];

/// Attempts to dissect an `enttec` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_enttec(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 5 {
        return None;
    }
    let head = payload.get(0..4)?;
    if !matches!(head, b"ESPP" | b"ESPR" | b"ESDD" | b"ESAP" | b"ESZZ") {
        return None;
    }
    let mut t = String::from("enttec");
    let end = match head {
        b"ESPP" => {
            push_str_if(&mut t, "head", "poll", "dmxdata");
            push_if(&mut t, "replytype", *payload.get(4)?, 0);
            5
        }
        b"ESPR" if payload.len() >= 14 => {
            push_str_if(&mut t, "head", "pollreply", "dmxdata");
            let ms: [u8; 6] = payload.get(4..10)?.try_into().ok()?;
            let mac = format_mac_lower(ms);
            push_str_if(&mut t, "nodemac", &mac, "02:00:00:00:00:01");
            push_if(&mut t, "nodetype", c_be_u16(payload, 10)?, 0);
            push_if(&mut t, "version", *payload.get(12)?, 1);
            push_if(&mut t, "switches", *payload.get(13)?, 0);
            14
        }
        b"ESDD" if payload.len() >= 9 => {
            let universe = *payload.get(4)?;
            let startcode = *payload.get(5)?;
            let datatype = *payload.get(6)?;
            let dlen = usize::from(c_be_u16(payload, 7)?);
            let dend = 9usize.checked_add(dlen)?;
            let dmx = payload.get(9..dend)?;
            push_if(&mut t, "universe", universe, 0);
            push_if(&mut t, "startcode", startcode, 0);
            let dt = match datatype {
                0 => String::from("raw"),
                1 => String::from("rle"),
                other => other.to_string(),
            };
            push_str_if(&mut t, "datatype", &dt, "raw");
            if dmx != DEFAULT_DMX {
                let _ = write!(t, " dmx \"{}\"", bytes_to_hex_lower(dmx));
            }
            dend
        }
        _ => return None,
    };

    Some(sd(
        Protocol::Enttec,
        t,
        payload.get(end..).unwrap_or(&[]).to_vec(),
    ))
}
