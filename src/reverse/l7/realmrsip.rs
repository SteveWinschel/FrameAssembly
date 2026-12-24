//! Realm Specific IP (`realmrsip`) reverse decompiler.
//!
//! Standard: RFC 3102 / RFC 3103.

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bytes_if, push_flag_if};
use crate::reverse::{ProtocolDissection, push_if};
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

/// Attempts to dissect a `realmrsip` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_realmrsip(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 4 || payload.first() != Some(&1) {
        return None;
    }
    let version = *payload.first()?;
    let msgtype = *payload.get(1)?;
    let plen = usize::from(c_be_u16(payload, 2)?);
    let end = 4usize.checked_add(plen)?;
    if end > payload.len() {
        return None;
    }
    let mut tokens = String::from("realmrsip");
    push_if(&mut tokens, "version", version, 1);
    match msgtype {
        1 => {}
        2 => push_flag_if(&mut tokens, "regreq", true),
        3 => push_flag_if(&mut tokens, "regresp", true),
        4 => push_flag_if(&mut tokens, "deregreq", true),
        5 => push_flag_if(&mut tokens, "assignreq", true),
        7 => push_flag_if(&mut tokens, "freereq", true),
        8 => push_flag_if(&mut tokens, "extendreq", true),
        other => push_if(&mut tokens, "msgtype", other, 1),
    }
    let mut pos = 4usize;
    if payload.get(pos..pos + 3) == Some(&[0x01, 0x00, 0x04])
        && let Some(cid) = c_be_u32(payload, pos + 3)
    {
        let _ = write!(tokens, " clientid {cid}");
        pos += 7;
    }
    push_bytes_if(&mut tokens, "params", payload.get(pos..end)?, &[]);
    Some(ProtocolDissection {
        protocol: Protocol::Realmrsip,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
