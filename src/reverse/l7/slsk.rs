//! SoulSeek Peer-to-Peer Protocol (`slsk`) reverse decompiler.
//!
//! Standard: SoulSeek Binary TCP Protocol (TCP 2234 / 2240 / 5534).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_le_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if};

/// Reads a SoulSeek `u32_le len` + UTF-8 string advancing `pos`.
fn read_slsk_str<'a>(data: &'a [u8], pos: &mut usize) -> Option<&'a str> {
    let len = usize::try_from(c_le_u32(data, *pos)?).ok()?;
    let start = pos.checked_add(4)?;
    let end = start.checked_add(len)?;
    let s = core::str::from_utf8(data.get(start..end)?).ok()?;
    *pos = end;
    Some(s)
}

/// Attempts to dissect a `slsk` TCP payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_slsk(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 8 {
        return None;
    }
    let msg_len = usize::try_from(c_le_u32(payload, 0)?).ok()?;
    if msg_len < 4 {
        return None;
    }
    let end = 4usize.checked_add(msg_len)?;
    if end > payload.len() {
        return None;
    }
    let code = c_le_u32(payload, 4)?;
    let body = payload.get(8..end)?;

    let mut tokens = String::from("slsk");
    push_if(&mut tokens, "msgcode", code, 1);

    if !body.is_empty() {
        let mut pos = 0usize;
        match code {
            1 => {
                if let (Some(u), Some(p), Some(v)) = (
                    read_slsk_str(body, &mut pos),
                    read_slsk_str(body, &mut pos),
                    c_le_u32(body, pos),
                ) && pos + 4 == body.len()
                {
                    push_str_if(&mut tokens, "username", u, "");
                    push_str_if(&mut tokens, "password", p, "");
                    push_if(&mut tokens, "clientver", v, 160);
                } else {
                    push_bytes_if(&mut tokens, "bodyhex", body, &[]);
                }
            }
            2 if body.len() == 4 => {
                push_if(&mut tokens, "waitport", c_le_u32(body, 0)?, 2234);
            }
            3 => {
                if let Some(u) = read_slsk_str(body, &mut pos)
                    && pos == body.len()
                {
                    push_str_if(&mut tokens, "username", u, "");
                } else {
                    push_bytes_if(&mut tokens, "bodyhex", body, &[]);
                }
            }
            13 => {
                if let Some(r) = read_slsk_str(body, &mut pos)
                    && pos == body.len()
                {
                    push_str_if(&mut tokens, "roomname", r, "");
                } else {
                    push_bytes_if(&mut tokens, "bodyhex", body, &[]);
                }
            }
            22 => {
                if let (Some(r), Some(c)) =
                    (read_slsk_str(body, &mut pos), read_slsk_str(body, &mut pos))
                    && pos == body.len()
                {
                    push_str_if(&mut tokens, "roomname", r, "");
                    push_str_if(&mut tokens, "chattext", c, "");
                } else {
                    push_bytes_if(&mut tokens, "bodyhex", body, &[]);
                }
            }
            26 if body.len() >= 8 => {
                let tok = c_le_u32(body, 0)?;
                pos = 4;
                if let Some(q) = read_slsk_str(body, &mut pos)
                    && pos == body.len()
                {
                    push_if(&mut tokens, "token", tok, 1);
                    push_str_if(&mut tokens, "query", q, "");
                } else {
                    push_bytes_if(&mut tokens, "bodyhex", body, &[]);
                }
            }
            _ => push_bytes_if(&mut tokens, "bodyhex", body, &[]),
        }
    }

    Some(ProtocolDissection {
        protocol: Protocol::Slsk,
        tokens,
        residual_payload: payload.get(end..)?.to_vec(),
        explicit_transport: None,
    })
}
