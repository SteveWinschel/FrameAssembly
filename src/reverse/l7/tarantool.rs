//! Tarantool IPROTO Binary Protocol (`tarantool`) reverse decompiler.
//!
//! Standard: Tarantool IPROTO Spec (<https://www.tarantool.io/en/doc/latest/reference/internals/iproto/>).

use alloc::string::String;
use core::fmt::Write as _;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, c_be_u64, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_hex, push_if};

/// Reads a MessagePack unsigned integer (up to `u64`) starting at `pos`.
fn read_mp_u64(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let tag = *buf.get(*pos)?;
    *pos = pos.checked_add(1)?;
    match tag {
        0x00..=0x7F => Some(u64::from(tag)),
        0xCC => {
            let v = u64::from(*buf.get(*pos)?);
            *pos = pos.checked_add(1)?;
            Some(v)
        }
        0xCD => {
            let v = u64::from(c_be_u16(buf, *pos)?);
            *pos = pos.checked_add(2)?;
            Some(v)
        }
        0xCE => {
            let v = u64::from(c_be_u32(buf, *pos)?);
            *pos = pos.checked_add(4)?;
            Some(v)
        }
        0xCF => {
            let v = c_be_u64(buf, *pos)?;
            *pos = pos.checked_add(8)?;
            Some(v)
        }
        _ => None,
    }
}

/// Attempts to dissect a `tarantool` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_tarantool(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 10 || payload.first() != Some(&0xCE) {
        return None;
    }
    let frame_len = usize::try_from(c_be_u32(payload, 1)?).ok()?;
    let end = 5usize.checked_add(frame_len)?;
    let frame = payload.get(5..end)?;
    let mut pos = 0usize;
    let htag = *frame.get(pos)?;
    if !(0x80..=0x8F).contains(&htag) {
        return None;
    }
    let hcnt = usize::from(htag & 0x0F);
    pos = pos.checked_add(1)?;

    let mut reqtype: Option<u8> = None;
    let mut sync: Option<u64> = None;
    let mut schemaid: Option<u32> = None;
    for _ in 0..hcnt {
        let key = read_mp_u64(frame, &mut pos)?;
        let val = read_mp_u64(frame, &mut pos)?;
        match key {
            0x00 => reqtype = Some(u8::try_from(val).ok()?),
            0x01 => sync = Some(val),
            0x05 => schemaid = Some(u32::try_from(val).ok()?),
            _ => return None,
        }
    }

    let mut tokens = String::from("tarantool");
    push_hex(
        &mut tokens,
        "reqtype",
        u64::from(reqtype.unwrap_or(0x40)),
        0x40,
        2,
    );
    push_if(&mut tokens, "sync", sync.unwrap_or(1), 1);
    if let Some(sc) = schemaid {
        let _ = write!(tokens, " schemaid {sc}");
    }

    let body = frame.get(pos..)?;
    if !body.is_empty() {
        let mut bpos;
        let mut ok = false;
        let mut spaceid: Option<u32> = None;
        let mut indexid: Option<u32> = None;
        let mut limit: Option<u32> = None;
        let mut offset: Option<u32> = None;
        if let Some(&btag) = body.first()
            && (0x81..=0x84).contains(&btag)
        {
            let bcnt = usize::from(btag & 0x0F);
            bpos = 1;
            ok = true;
            for _ in 0..bcnt {
                let (Some(k), Some(v)) =
                    (read_mp_u64(body, &mut bpos), read_mp_u64(body, &mut bpos))
                else {
                    ok = false;
                    break;
                };
                match k {
                    0x10 => spaceid = u32::try_from(v).ok(),
                    0x11 => indexid = u32::try_from(v).ok(),
                    0x12 => limit = u32::try_from(v).ok(),
                    0x13 => offset = u32::try_from(v).ok(),
                    _ => {
                        ok = false;
                        break;
                    }
                }
            }
            if bpos != body.len() {
                ok = false;
            }
        }
        if ok {
            if let Some(v) = spaceid {
                let _ = write!(tokens, " spaceid {v}");
            }
            if let Some(v) = indexid {
                let _ = write!(tokens, " indexid {v}");
            }
            if let Some(v) = limit {
                let _ = write!(tokens, " limit {v}");
            }
            if let Some(v) = offset {
                let _ = write!(tokens, " offset {v}");
            }
        } else {
            push_bytes_if(&mut tokens, "body", body, &[]);
        }
    }

    Some(ProtocolDissection {
        protocol: Protocol::Tarantool,
        tokens,
        residual_payload: payload.get(end..)?.to_vec(),
        explicit_transport: None,
    })
}
