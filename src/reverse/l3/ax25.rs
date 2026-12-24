//! Amateur Radio AX.25 over IP (`ax25`) reverse decompiler.
//!
//! Standard: AX.25 Link Access Protocol v2.2 / RFC 1226 / IP Proto 93.

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::push_bool_if;
use crate::reverse::{push_hex, push_if, push_str_if};
use alloc::string::String;

/// Decodes a 7-byte shifted AX.25 callsign field into `(callsign, ssid, hbit, is_last)`.
fn read_callsign(b: &[u8]) -> Option<(String, u8, bool, bool)> {
    if b.len() < 7 {
        return None;
    }
    let mut s = String::with_capacity(6);
    for &byte in b.get(..6)? {
        let ch = byte >> 1;
        if (0x20..0x7F).contains(&ch) {
            s.push(ch as char);
        }
    }
    let trimmed = String::from(s.trim_end());
    let sb = *b.get(6)?;
    Some((
        trimmed,
        (sb >> 1) & 0x0F,
        (sb & 0x80) != 0,
        (sb & 0x01) != 0,
    ))
}

/// Attempts to dissect a `ax25` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ax25(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 16 {
        return None;
    }
    let (dstcall, dstssid, _, _) = read_callsign(payload.get(0..7)?)?;
    let (srccall, srcssid, _, src_last) = read_callsign(payload.get(7..14)?)?;
    let mut pos = 14usize;
    let mut digi: Option<(String, u8, bool)> = None;
    if !src_last && payload.len() >= 23 {
        let (dc, ds, dh, _) = read_callsign(payload.get(14..21)?)?;
        digi = Some((dc, ds, dh));
        pos = 21;
    }
    let control = *payload.get(pos)?;
    let pid = *payload.get(pos + 1)?;
    pos += 2;
    let mut tokens = String::from("ax25");
    push_str_if(&mut tokens, "dstcall", &dstcall, "APRS");
    push_if(&mut tokens, "dstssid", dstssid, 0);
    push_str_if(&mut tokens, "srccall", &srccall, "N0CALL");
    push_if(&mut tokens, "srcssid", srcssid, 0);
    if let Some((dc, ds, dh)) = digi {
        push_str_if(&mut tokens, "digicall", &dc, "");
        push_if(&mut tokens, "digissid", ds, 0);
        push_bool_if(&mut tokens, "digihbit", dh, false);
    }
    push_hex(&mut tokens, "control", u64::from(control), 0x03, 2);
    push_hex(&mut tokens, "pid", u64::from(pid), 0xF0, 2);
    let rest = payload.get(pos..).unwrap_or(&[]);
    let mut consumed = pos;
    if let Ok(info) = core::str::from_utf8(rest)
        && info.chars().all(|c| !c.is_control())
    {
        push_str_if(&mut tokens, "info", info, "TEST");
        consumed = payload.len();
    }
    Some(ProtocolDissection {
        protocol: Protocol::Ax25,
        tokens,
        residual_payload: payload.get(consumed..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
