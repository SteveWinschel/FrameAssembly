//! CAST Client Control Protocol (`cast`) reverse decompiler.
//!
//! Standard: Open CAST Client Control Protocol (TCP 4224).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_le_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_hex, push_if, sd};

/// Attempts to dissect a `cast` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_cast(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 16 {
        return None;
    }
    let datalen = c_le_u32(payload, 0)?;
    if datalen < 8 {
        return None;
    }
    let body_len = usize::try_from(datalen.checked_sub(8)?).ok()?;
    let end = 16usize.checked_add(body_len)?;
    if end > payload.len() {
        return None;
    }
    let marker = c_le_u32(payload, 4)?;
    let msgid = c_le_u32(payload, 8)?;
    let version = c_le_u32(payload, 12)?;
    let body = payload.get(16..end)?;

    let mut t = String::from("cast");
    push_hex(&mut t, "marker", u64::from(marker), 0, 8);
    push_if(&mut t, "msgid", msgid, 0);
    push_if(&mut t, "version", version, 0);
    push_bytes_if(&mut t, "body", body, &[]);
    Some(sd(
        Protocol::Cast,
        t,
        payload.get(end..).unwrap_or(&[]).to_vec(),
    ))
}
