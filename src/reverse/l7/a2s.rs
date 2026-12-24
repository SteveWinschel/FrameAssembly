//! Valve Source Engine Query (A2S) (`a2s`) reverse decompiler.
//!
//! Standard: Valve Developer Wiki Server Queries (<https://developer.valvesoftware.com/wiki/Server_queries>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::c_le_u32;
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Reads a NUL-terminated UTF-8 string from `data` starting at `off`.
fn read_cstr(data: &[u8], off: usize) -> Option<(&str, usize)> {
    let nul_rel = data.get(off..)?.iter().position(|&b| b == 0)?;
    let s = core::str::from_utf8(data.get(off..off + nul_rel)?).ok()?;
    Some((s, off + nul_rel + 1))
}

/// Attempts to dissect an `a2s` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_a2s(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 5
        || payload.get(0..4) != Some(&[0xFF, 0xFF, 0xFF, 0xFF])
        || !matches!(payload[4], 0x54 | 0x55 | 0x56 | 0x49 | 0x44 | 0x45 | 0x41)
    {
        return None;
    }
    let pkttype = payload[4];
    let mut t = String::from("a2s");
    push_if(&mut t, "pkttype", pkttype, 0x54);
    let end = match pkttype {
        0x54 => {
            let (q, p1) = read_cstr(payload, 5)?;
            push_str_if(&mut t, "payloadstr", q, "Source Engine Query");
            if payload.len() == p1 + 4 {
                push_if(&mut t, "challenge", c_le_u32(payload, p1)? as i32, 0);
                p1 + 4
            } else {
                p1
            }
        }
        0x55 | 0x56 | 0x41 if payload.len() >= 9 => {
            push_if(&mut t, "challenge", c_le_u32(payload, 5)? as i32, -1);
            9
        }
        0x49 if payload.len() >= 10 => {
            let proto = payload[5];
            let (host, p1) = read_cstr(payload, 6)?;
            let (map, p2) = read_cstr(payload, p1)?;
            let players = *payload.get(p2)?;
            let maxplayers = *payload.get(p2 + 1)?;
            push_if(&mut t, "protocol", proto, 17);
            push_str_if(&mut t, "hostname", host, "");
            push_str_if(&mut t, "mapname", map, "");
            push_if(&mut t, "players", players, 0);
            push_if(&mut t, "maxplayers", maxplayers, 0);
            p2 + 2
        }
        _ => 5,
    };
    Some(sd(
        Protocol::A2s,
        t,
        payload.get(end..).unwrap_or(&[]).to_vec(),
    ))
}
