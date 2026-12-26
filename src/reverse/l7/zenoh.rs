//! Eclipse Zenoh v1 Wire Protocol (`zenoh`) reverse decompiler.
//!
//! Standard: Eclipse Zenoh Protocol Specification (<https://zenoh.io/docs/manual/protocol/>).

use alloc::string::String;
use core::fmt::Write as _;

use crate::ast::Protocol;
use crate::reverse::carriers::push_bytes_if;
use crate::reverse::{ProtocolDissection, push_if, push_str_if};

/// Reads a bounded unsigned LEB128 integer (Zenoh VLE) starting at `pos`.
fn read_vle(buf: &[u8], pos: &mut usize) -> Option<u32> {
    let mut val = 0u32;
    let mut shift = 0u32;
    loop {
        let b = *buf.get(*pos)?;
        *pos = pos.checked_add(1)?;
        val |= u32::from(b & 0x7F).checked_shl(shift)?;
        if (b & 0x80) == 0 {
            return Some(val);
        }
        shift = shift.checked_add(7)?;
        if shift >= 28 {
            return None;
        }
    }
}

/// Attempts to dissect a `zenoh` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_zenoh(payload: &[u8]) -> Option<ProtocolDissection> {
    let hdr = *payload.first()?;
    let flags = (hdr >> 5) & 0x07;
    let msgid = hdr & 0x1F;
    let mut pos = 1usize;
    let mut tokens = String::from("zenoh");

    if matches!(msgid, 0 | 1 | 3) {
        let whatami = *payload.get(pos)?;
        pos = pos.checked_add(1)?;
        if !matches!(whatami, 1 | 2 | 4) {
            return None;
        }
        let zlen = usize::try_from(read_vle(payload, &mut pos)?).ok()?;
        let zid = payload.get(pos..pos.checked_add(zlen)?)?;
        pos = pos.checked_add(zlen)?;
        push_if(&mut tokens, "msgid", msgid, 1);
        push_if(&mut tokens, "flags", flags, 0);
        push_if(&mut tokens, "whatami", whatami, 2);
        push_bytes_if(&mut tokens, "zid", zid, &[]);
    } else {
        let seqnum = read_vle(payload, &mut pos)?;
        let encoding = *payload.get(pos)?;
        pos = pos.checked_add(1)?;
        let has_expr = (flags & 0x02) != 0;
        let mut exprid: Option<u32> = None;
        let mut keyexpr = "";
        if has_expr {
            let eid = read_vle(payload, &mut pos)?;
            let klen = usize::try_from(read_vle(payload, &mut pos)?).ok()?;
            let kb = payload.get(pos..pos.checked_add(klen)?)?;
            pos = pos.checked_add(klen)?;
            exprid = Some(eid);
            keyexpr = core::str::from_utf8(kb).ok()?;
        }
        let plen = usize::try_from(read_vle(payload, &mut pos)?).ok()?;
        let body = payload.get(pos..pos.checked_add(plen)?)?;
        pos = pos.checked_add(plen)?;
        push_if(&mut tokens, "msgid", msgid, 4);
        push_if(&mut tokens, "flags", flags, if has_expr { 3 } else { 1 });
        push_if(&mut tokens, "seqnum", seqnum, 1);
        push_if(&mut tokens, "encoding", encoding, 0);
        if let Some(eid) = exprid
            && (eid != 0 || keyexpr.is_empty())
        {
            let _ = write!(tokens, " exprid {eid}");
        }
        push_str_if(&mut tokens, "keyexpr", keyexpr, "");
        push_bytes_if(&mut tokens, "payloaddata", body, b"hello");
    }

    Some(ProtocolDissection {
        protocol: Protocol::Zenoh,
        tokens,
        residual_payload: payload.get(pos..)?.to_vec(),
        explicit_transport: None,
    })
}
