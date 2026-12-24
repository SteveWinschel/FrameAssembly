//! MPEG DSM-CC (`dsmcc`) reverse decompiler.
//!
//! Standard: ISO/IEC 13818-6 (TCP/UDP `13819`).

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, sd};
use alloc::string::String;

/// Attempts to dissect a `dsmcc` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_dsmcc(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 12 || payload.first() != Some(&0x11) {
        return None;
    }
    let disc = *payload.first()?;
    let dsctype = *payload.get(1)?;
    let msgid = c_be_u16(payload, 2)?;
    let txid = c_be_u32(payload, 4)?;
    let reserved = *payload.get(8)?;
    let adaptlen = *payload.get(9)?;
    let mlen = usize::from(c_be_u16(payload, 10)?);
    let body_start = 12usize.checked_add(usize::from(adaptlen))?;
    let end = body_start.checked_add(mlen)?;
    let body = payload.get(body_start..end)?;
    let mut t = String::from("dsmcc");
    push_if(&mut t, "discriminator", disc, 0x11);
    push_if(&mut t, "dsctype", dsctype, 3);
    push_if(&mut t, "msgid", msgid, 0x4000);
    push_if(&mut t, "txid", txid, 1);
    push_if(&mut t, "reserved", reserved, 0);
    push_if(&mut t, "adaptlen", adaptlen, 0);
    if body.len() == 6 && body.get(3) == Some(&0) && body.iter().any(|&b| b != 0) {
        push_if(&mut t, "moduleid", c_be_u16(body, 0)?, 0);
        push_if(&mut t, "modulever", *body.get(2)?, 0);
        push_if(&mut t, "blocknum", c_be_u16(body, 4)?, 0);
    } else {
        push_bytes_if(&mut t, "data", body, &[]);
    }

    Some(sd(
        Protocol::Dsmcc,
        t,
        payload.get(end..).unwrap_or(&[]).to_vec(),
    ))
}
