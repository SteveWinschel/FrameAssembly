//! Apple Network-MIDI Session Protocol (RTP-MIDI) (`applemidi`) reverse decompiler.
//!
//! Standard: AppleMIDI / RFC 6295 (UDP `5004`/`5005`, magic `0xFFFF`).

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u32, c_be_u64};
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};
use alloc::string::String;

/// Attempts to dissect an `applemidi` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_applemidi(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 12 || payload.get(0..2) != Some(&[0xFF, 0xFF]) {
        return None;
    }
    let cmd = payload.get(2..4)?;
    let cmd_kw = match cmd {
        b"IN" => "in",
        b"OK" => "ok",
        b"NO" => "no",
        b"BY" => "by",
        b"CK" => "ck",
        b"RS" => "rs",
        _ => return None,
    };

    let mut t = String::from("applemidi");
    push_str_if(&mut t, "cmd", cmd_kw, "in");
    let end = match cmd {
        b"CK" if payload.len() >= 36 => {
            push_if(&mut t, "ssrc", c_be_u32(payload, 4)?, 0xAABB_CCDD);
            push_if(&mut t, "count", *payload.get(8)?, 0);
            push_if(&mut t, "ts1", c_be_u64(payload, 12)?, 0);
            push_if(&mut t, "ts2", c_be_u64(payload, 20)?, 0);
            push_if(&mut t, "ts3", c_be_u64(payload, 28)?, 0);
            36
        }
        b"RS" if payload.len() >= 12 => {
            push_if(&mut t, "ssrc", c_be_u32(payload, 4)?, 0xAABB_CCDD);
            push_if(&mut t, "rseqno", c_be_u32(payload, 8)?, 0);
            12
        }
        _ if payload.len() >= 16 => {
            push_if(&mut t, "version", c_be_u32(payload, 4)?, 2);
            push_if(&mut t, "token", c_be_u32(payload, 8)?, 0x1234_5678);
            push_if(&mut t, "ssrc", c_be_u32(payload, 12)?, 0xAABB_CCDD);
            if matches!(cmd, b"IN" | b"OK" | b"NO") && payload.len() > 16 {
                let nul_rel = payload.get(16..)?.iter().position(|&b| b == 0)?;
                if let Ok(name) = core::str::from_utf8(payload.get(16..16 + nul_rel)?) {
                    push_str_if(&mut t, "name", name, "FA");
                }
                16 + nul_rel + 1
            } else {
                16
            }
        }
        _ => return None,
    };

    Some(sd(
        Protocol::Applemidi,
        t,
        payload.get(end..).unwrap_or(&[]).to_vec(),
    ))
}
