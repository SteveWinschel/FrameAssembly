//! TeamSpeak 2 Voice Protocol (`ts2`) reverse decompiler.
//!
//! Standard: TeamSpeak 2 Proprietary UDP Protocol (UDP 8767).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::builders::carriers::crc32_ieee;
use crate::reverse::carriers::{c_be_u16, c_le_u16, c_le_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_hex, push_if, push_str_if};

/// Reads a 1-byte length-prefixed UTF-8 string advancing `pos`.
fn read_pstr<'a>(data: &'a [u8], pos: &mut usize) -> Option<&'a str> {
    let len = usize::from(*data.get(*pos)?);
    let start = pos.checked_add(1)?;
    let end = start.checked_add(len)?;
    let s = core::str::from_utf8(data.get(start..end)?).ok()?;
    *pos = end;
    Some(s)
}

/// Attempts to dissect a `ts2` UDP payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ts2(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 24 {
        return None;
    }
    let pktclass = c_be_u16(payload, 0)?;
    if !matches!(pktclass, 0xf4be | 0xf4bf) {
        return None;
    }
    let wire_crc = c_le_u32(payload, 16)?;
    let mut tmp = payload.to_vec();
    if let Some(slot) = tmp.get_mut(16..20) {
        slot.copy_from_slice(&[0u8; 4]);
    }
    if crc32_ieee(&tmp) != wire_crc {
        return None;
    }

    let pkttype = c_le_u16(payload, 2)?;
    let privkey = c_le_u32(payload, 4)?;
    let pubkey = c_le_u32(payload, 8)?;
    let pktcnt = c_le_u32(payload, 12)?;
    let codec = *payload.get(20)?;

    let mut tokens = String::from("ts2");
    push_hex(&mut tokens, "pktclass", u64::from(pktclass), 0xf4be, 4);
    push_if(&mut tokens, "pkttype", pkttype, 1);
    push_if(&mut tokens, "privkey", privkey, 0);
    push_if(&mut tokens, "pubkey", pubkey, 0);
    push_if(&mut tokens, "pktcnt", pktcnt, 0);
    push_if(&mut tokens, "codec", codec, 0);

    let mut pos = 24usize;
    if payload.len() >= 28 {
        let mut try_pos = pos;
        if let (Some(cv), Some(nick), Some(login), Some(pw)) = (
            read_pstr(payload, &mut try_pos),
            read_pstr(payload, &mut try_pos),
            read_pstr(payload, &mut try_pos),
            read_pstr(payload, &mut try_pos),
        ) {
            push_str_if(&mut tokens, "clientver", cv, "");
            push_str_if(&mut tokens, "nickname", nick, "");
            push_str_if(&mut tokens, "loginname", login, "");
            push_str_if(&mut tokens, "password", pw, "");
            pos = try_pos;
        }
    }
    push_bytes_if(&mut tokens, "bodyhex", payload.get(pos..)?, &[]);

    Some(ProtocolDissection {
        protocol: Protocol::Ts2,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
