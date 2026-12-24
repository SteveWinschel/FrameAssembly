//! Tibia MMORPG Protocol (`tibia`) reverse decompiler.
//!
//! Standard: CipSoft Tibia Login/Game TCP Protocol (TCP 7171 / 7172).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_le_u16, c_le_u32, push_bytes_if, push_flag_if};
use crate::reverse::{ProtocolDissection, push_hex, push_if, push_str_if};

/// Attempts to dissect a `tibia` TCP payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_tibia(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 3 {
        return None;
    }
    let body_len = usize::from(c_le_u16(payload, 0)?);
    let end = 2usize.checked_add(body_len)?;
    if end > payload.len() {
        return None;
    }
    let raw = payload.get(2..end)?;

    let (inner, useadler, adler_override) = if raw.len() >= 22
        && let Some(csum) = c_le_u32(raw, 0)
        && let Some(sub) = raw.get(4..)
        && crate::builders::l7::tibia::adler32(sub) == csum
    {
        (sub, true, None)
    } else if raw.len() >= 22
        && let Some(csum) = c_le_u32(raw, 0)
        && raw.get(1..3) != Some(&[0x00, 0x02])
        && raw.get(5..7) == Some(&[0x00, 0x02])
    {
        (raw.get(4..)?, true, Some(csum))
    } else {
        (raw, false, None)
    };

    if inner.len() < 18 {
        return None;
    }
    let cmd = *inner.first()?;
    let oscode = c_le_u16(inner, 1)?;
    let clientver = c_le_u16(inner, 3)?;
    let datsig = c_le_u32(inner, 5)?;
    let sprsig = c_le_u32(inner, 9)?;
    let picsig = c_le_u32(inner, 13)?;

    let mut tokens = String::from("tibia");
    push_flag_if(&mut tokens, "useadler", useadler);
    if let Some(csum) = adler_override {
        push_hex(&mut tokens, "adler32", u64::from(csum), 0, 8);
    }
    push_if(&mut tokens, "cmd", cmd, 1);
    push_if(&mut tokens, "oscode", oscode, 512);
    push_if(&mut tokens, "clientver", clientver, 860);
    push_hex(&mut tokens, "datsig", u64::from(datsig), 0, 8);
    push_hex(&mut tokens, "sprsig", u64::from(sprsig), 0, 8);
    push_hex(&mut tokens, "picsig", u64::from(picsig), 0, 8);

    let mut pos = 18usize;
    if inner.len() >= 22
        && let Some(alen) = c_le_u16(inner, pos)
        && let Some(clen_off) = pos.checked_add(2)?.checked_add(usize::from(alen))
        && let Some(clen) = c_le_u16(inner, clen_off)
        && let Some(str_end) = clen_off.checked_add(2)?.checked_add(usize::from(clen))
        && str_end <= inner.len()
        && let Ok(acc) = core::str::from_utf8(inner.get(pos + 2..clen_off)?)
        && let Ok(chr) = core::str::from_utf8(inner.get(clen_off + 2..str_end)?)
    {
        push_str_if(&mut tokens, "account", acc, "");
        push_str_if(&mut tokens, "charname", chr, "");
        pos = str_end;
    }
    push_bytes_if(&mut tokens, "bodyhex", inner.get(pos..)?, &[]);

    Some(ProtocolDissection {
        protocol: Protocol::Tibia,
        tokens,
        residual_payload: payload.get(end..)?.to_vec(),
        explicit_transport: None,
    })
}
