//! Laplink (`laplink`) reverse decompiler.
//!
//! Standard: Laplink Gold/PCsync Wire Protocol (IANA TCP/UDP 1547).

use alloc::string::String;

use crate::ast::Protocol;
use crate::builders::l7::laplink::DEFAULT_IDENT;
use crate::reverse::carriers::{c_be_u16, c_be_u32};
use crate::reverse::{ProtocolDissection, push_hex, push_str_if, sd};

/// Attempts to dissect a `laplink` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_laplink(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 6 {
        return None;
    }
    let ident = c_be_u32(payload, 0)?;
    let host_len = usize::from(c_be_u16(payload, 4)?);
    let end = 6usize.checked_add(host_len)?;
    if end > payload.len() || (ident != DEFAULT_IDENT && end != payload.len()) {
        return None;
    }
    let hostname = core::str::from_utf8(payload.get(6..end)?).ok()?;
    let mut out = String::from("laplink");
    push_hex(
        &mut out,
        "ident",
        u64::from(ident),
        u64::from(DEFAULT_IDENT),
        8,
    );
    push_str_if(&mut out, "hostname", hostname, "");
    Some(sd(
        Protocol::Laplink,
        out,
        payload.get(end..).unwrap_or(&[]).to_vec(),
    ))
}
