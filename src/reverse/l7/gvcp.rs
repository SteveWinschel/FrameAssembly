//! GigE Vision Control Protocol (GVCP) (`gvcp`) reverse decompiler.
//!
//! Standard: AIA GigE Vision 2.x (UDP `3956`).

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bool_if, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};
use alloc::string::{String, ToString};

/// Maps a GVCP command code (even command) to its lowercase keyword.
fn cmd_name(cmd: u16) -> String {
    match cmd {
        0x0002 => String::from("discovery"),
        0x0004 => String::from("forceip"),
        0x0040 => String::from("packetresend"),
        0x0080 => String::from("readreg"),
        0x0082 => String::from("writereg"),
        0x0084 => String::from("readmem"),
        0x0086 => String::from("writemem"),
        other => other.to_string(),
    }
}

/// Attempts to dissect a `gvcp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_gvcp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 8 {
        return None;
    }
    let cmd_raw = c_be_u16(payload, 2)?;
    let plen = usize::from(c_be_u16(payload, 4)?);
    let end = 8usize.checked_add(plen)?;
    if end > payload.len() {
        return None;
    }
    let reqid = c_be_u16(payload, 6)?;
    let body = payload.get(8..end)?;
    let is_ack = (cmd_raw & 1) == 1 && payload.first() != Some(&0x42);
    let base_cmd = if is_ack { cmd_raw - 1 } else { cmd_raw };

    let mut t = String::from("gvcp");
    if is_ack {
        let status = c_be_u16(payload, 0)?;
        push_bool_if(&mut t, "isack", true, false);
        push_if(&mut t, "status", status, 0);
    } else {
        push_if(&mut t, "key", *payload.first()?, 0x42);
        push_if(&mut t, "flags", *payload.get(1)?, 0x11);
    }
    let cn = cmd_name(base_cmd);
    push_str_if(&mut t, "cmd", &cn, "discovery");
    push_if(&mut t, "reqid", reqid, 1);

    if base_cmd == 0x0080 && body.len() == 4 {
        push_if(&mut t, "regaddr", c_be_u32(body, 0)?, 0);
    } else if base_cmd == 0x0082 && body.len() == 8 {
        push_if(&mut t, "regaddr", c_be_u32(body, 0)?, 0);
        push_if(&mut t, "regval", c_be_u32(body, 4)?, 0);
    } else if base_cmd == 0x0084 && body.len() == 8 {
        push_if(&mut t, "regaddr", c_be_u32(body, 0)?, 0);
        push_if(&mut t, "memcount", c_be_u16(body, 6)?, 4);
    } else {
        push_bytes_if(&mut t, "data", body, &[]);
    }

    Some(sd(
        Protocol::Gvcp,
        t,
        payload.get(end..).unwrap_or(&[]).to_vec(),
    ))
}
