//! Kyoto Tycoon Binary Protocol (`kt`) reverse decompiler.
//!
//! Standard: Kyoto Tycoon Binary Wire Protocol.

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u32, c_be_u64, push_flag_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if};
use alloc::string::String;

/// Attempts to dissect a `kt` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_kt(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 17 {
        return None;
    }
    let magic = *payload.first()?;
    if !(0xB0..=0xBF).contains(&magic) {
        return None;
    }
    let flags = c_be_u32(payload, 1)?;
    let ts = c_be_u64(payload, 5)?;
    let sid = c_be_u32(payload, 13)?;
    let mut tokens = String::from("kt");
    match magic {
        0xB1 => {}
        0xB4 => push_flag_if(&mut tokens, "playscript", true),
        0xB8 => push_flag_if(&mut tokens, "setbulk", true),
        0xB9 => push_flag_if(&mut tokens, "removebulk", true),
        0xBA => push_flag_if(&mut tokens, "getbulk", true),
        other => push_if(&mut tokens, "magic", other, 0xB1),
    }
    push_if(&mut tokens, "flags", flags, 0);
    push_if(&mut tokens, "ts", ts, 0);
    push_if(&mut tokens, "sid", sid, 0);

    let mut pos = 17usize;
    if payload.len() >= 25
        && let (Some(klen), Some(vlen)) = (
            c_be_u32(payload, 17).and_then(|v| usize::try_from(v).ok()),
            c_be_u32(payload, 21).and_then(|v| usize::try_from(v).ok()),
        )
        && let Some(k_end) = 25usize.checked_add(klen)
        && let Some(v_end) = k_end.checked_add(vlen)
        && v_end <= payload.len()
        && let Ok(key) = core::str::from_utf8(payload.get(25..k_end)?)
        && let Ok(val) = core::str::from_utf8(payload.get(k_end..v_end)?)
    {
        push_str_if(&mut tokens, "key", key, "");
        push_str_if(&mut tokens, "value", val, "");
        pos = v_end;
    }
    Some(ProtocolDissection {
        protocol: Protocol::Kt,
        tokens,
        residual_payload: payload.get(pos..)?.to_vec(),
        explicit_transport: None,
    })
}
