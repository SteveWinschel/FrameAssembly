//! IEEE 802.3 MAC Control (PAUSE) (`macc`) reverse decompiler.
//!
//! Standard: IEEE 802.3 Annex 31B (`EtherType = 0x8808`, guards against PFC `0x0101`).

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};
use alloc::string::{String, ToString};

/// Formats a MAC Control opcode `u16` to its canonical keyword or decimal fallback.
fn opcode_name(val: u16) -> String {
    match val {
        0x0001 => String::from("pause"),
        0x0002 => String::from("gate"),
        0x0003 => String::from("report"),
        0x0004 => String::from("registerreq"),
        0x0005 => String::from("register"),
        0x0006 => String::from("registerack"),
        other => other.to_string(),
    }
}

/// Attempts to dissect a `macc` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_macc(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 4 {
        return None;
    }
    let opcode = c_be_u16(payload, 0)?;
    // Leave IEEE 802.1Qbb PFC (`0x0101`) to `crate::reverse::l2::pfc`.
    if opcode == 0x0101 {
        return None;
    }

    let mut t = String::from("macc");
    let op_name = opcode_name(opcode);
    push_str_if(&mut t, "opcode", &op_name, "pause");

    let mut end = payload.len().min(46);
    if opcode == 0x0001 {
        let quanta = c_be_u16(payload, 2)?;
        push_if(&mut t, "quanta", quanta, 0);
        if let Some(tail) = payload.get(4..end) {
            let nz = tail.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
            if nz > 0 {
                push_bytes_if(&mut t, "data", tail.get(..nz)?, &[]);
            }
        }
        let padlen = end.saturating_sub(4).min(42) as u8;
        push_if(&mut t, "padlen", padlen, 42);
    } else if payload.len() >= 16 {
        let timestamp = c_be_u32(payload, 2)?;
        let grantcount = *payload.get(6)?;
        let flags = *payload.get(7)?;
        let llid = c_be_u16(payload, 8)?;
        let synctime = c_be_u16(payload, 10)?;
        let echoed = c_be_u16(payload, 12)?;
        let quanta = c_be_u16(payload, 14)?;
        push_if(&mut t, "timestamp", timestamp, 0);
        push_if(&mut t, "grantcount", grantcount, 0);
        push_if(&mut t, "flags", flags, 0);
        push_if(&mut t, "llid", llid, 0);
        push_if(&mut t, "synctime", synctime, 0);
        push_if(&mut t, "echoed", echoed, 0);
        push_if(&mut t, "quanta", quanta, 0);
        end = payload.len().min(46);
    }

    Some(sd(
        Protocol::Macc,
        t,
        payload.get(end..).unwrap_or(&[]).to_vec(),
    ))
}
