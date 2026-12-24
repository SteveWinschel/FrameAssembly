//! ICQ Legacy UDP Protocol (`icq`) reverse decompiler.
//!
//! Standard: Mirabilis ICQ UDP v2–v5 Protocol (UDP 4000).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_le_u16, c_le_u32};
use crate::reverse::{ProtocolDissection, push_hex, push_if, push_str_if};

/// Attempts to dissect an `icq` UDP payload, deferring to `rocplus` on valid ROC+ frames.
pub(crate) fn dissect_icq(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 24 {
        return None;
    }
    let icqver = c_le_u16(payload, 0)?;
    if !matches!(icqver, 2..=5) {
        return None;
    }
    // Defer to Emerson ROC Plus on UDP 4000 if framing and CRC-16 match ROC+.
    if payload.get(3) == Some(&0x00)
        && let Some(rlen) = payload.get(5)
        && 8usize.checked_add(usize::from(*rlen)) == Some(payload.len())
        && let Some(body) = payload.get(..payload.len() - 2)
        && let Some(crc_wire) = c_le_u16(payload, payload.len() - 2)
        && crate::builders::l7::rocplus::compute_rocplus_crc16(body) == crc_wire
    {
        return None;
    }

    let icqzero = c_le_u32(payload, 2)?;
    let uin = c_le_u32(payload, 6)?;
    let sessionid = c_le_u32(payload, 10)?;
    let icqcmd = c_le_u16(payload, 14)?;
    let icqseq1 = c_le_u16(payload, 16)?;
    let icqseq2 = c_le_u16(payload, 18)?;
    let checkcode = c_le_u32(payload, 20)?;

    let mut tokens = String::from("icq");
    push_if(&mut tokens, "icqver", icqver, 5);
    push_if(&mut tokens, "icqzero", icqzero, 0);
    push_if(&mut tokens, "uin", uin, 0);
    push_hex(&mut tokens, "sessionid", u64::from(sessionid), 0, 8);
    push_if(&mut tokens, "icqcmd", icqcmd, 0);
    push_if(&mut tokens, "icqseq1", icqseq1, 0);
    push_if(&mut tokens, "icqseq2", icqseq2, 0);
    push_hex(&mut tokens, "checkcode", u64::from(checkcode), 0, 8);

    let mut pos = 24usize;
    if payload.len() >= 36
        && let Some(pw_len) = c_le_u16(payload, 32)
        && let Some(msg_len_off) = 34usize.checked_add(usize::from(pw_len))
        && let Some(msg_len) = c_le_u16(payload, msg_len_off)
        && let Some(end) = msg_len_off
            .checked_add(2)?
            .checked_add(usize::from(msg_len))
        && end <= payload.len()
        && let Ok(pw) = core::str::from_utf8(payload.get(34..msg_len_off)?)
        && let Ok(msg) = core::str::from_utf8(payload.get(msg_len_off + 2..end)?)
    {
        push_if(&mut tokens, "clientport", c_le_u32(payload, 24)?, 0);
        push_hex(
            &mut tokens,
            "status",
            u64::from(c_le_u32(payload, 28)?),
            0,
            8,
        );
        push_str_if(&mut tokens, "password", pw, "");
        push_str_if(&mut tokens, "msgtext", msg, "");
        pos = end;
    }

    Some(ProtocolDissection {
        protocol: Protocol::Icq,
        tokens,
        residual_payload: payload.get(pos..)?.to_vec(),
        explicit_transport: None,
    })
}
