//! Elasticsearch Binary Transport (`elasticsearch`) reverse decompiler.
//!
//! Standard: Elasticsearch Transport Protocol v6+ (TCP 9300).

use alloc::string::String;

use crate::ast::Protocol;
use crate::builders::l7::elasticsearch::DEFAULT_VERSION;
use crate::reverse::carriers::{c_be_u16, c_be_u32, c_be_u64, push_bool_if, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_hex, push_if, push_str_if, sd};

/// Attempts to dissect an `elasticsearch` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_elasticsearch(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 23 || payload.get(0..2) != Some(b"ES") {
        return None;
    }
    let msg_len = usize::try_from(c_be_u32(payload, 2)?).ok()?;
    let total_len = 6usize.checked_add(msg_len)?;
    if total_len < 23 || total_len > payload.len() {
        return None;
    }
    let reqid = c_be_u64(payload, 6)?;
    let raw_flags = *payload.get(14)?;
    let isresponse = (raw_flags & 0x01) != 0;
    let iserror = (raw_flags & 0x02) != 0;
    let statusflags = raw_flags & !0x03;
    let version = c_be_u32(payload, 15)?;
    let hdrlen = usize::try_from(c_be_u32(payload, 19)?).ok()?;
    let body_start = 23usize.checked_add(hdrlen)?;
    if body_start > total_len {
        return None;
    }

    let mut clustername = "";
    let mut nodename = "";
    let mut nodeid = "";
    let mut action = "";
    let mut pos = 23usize;
    let mut parsed_any = false;
    while pos + 3 <= body_start {
        let tag = *payload.get(pos)?;
        if tag == 0 {
            break;
        }
        let len = usize::from(c_be_u16(payload, pos + 1)?);
        let vstart = pos.checked_add(3)?;
        let vend = vstart.checked_add(len)?;
        if vend > body_start {
            break;
        }
        let text = core::str::from_utf8(payload.get(vstart..vend)?).ok()?;
        match tag {
            1 => clustername = text,
            2 => nodename = text,
            3 => nodeid = text,
            4 => action = text,
            _ => break,
        }
        parsed_any = true;
        pos = vend;
    }

    let extra = payload.get(body_start..total_len)?;
    let mut tokens = String::from("elasticsearch");
    push_if(&mut tokens, "reqid", reqid, 1);
    push_hex(&mut tokens, "statusflags", u64::from(statusflags), 0, 2);
    push_bool_if(&mut tokens, "isresponse", isresponse, false);
    push_bool_if(&mut tokens, "iserror", iserror, false);
    push_if(&mut tokens, "version", version, DEFAULT_VERSION);
    if !parsed_any && hdrlen > 0 {
        push_if(&mut tokens, "hdrlen", hdrlen, 0);
    }
    push_str_if(&mut tokens, "clustername", clustername, "");
    push_str_if(&mut tokens, "nodename", nodename, "");
    push_str_if(&mut tokens, "nodeid", nodeid, "");
    push_str_if(&mut tokens, "action", action, "");
    push_bytes_if(&mut tokens, "body", extra, &[]);

    let residual = payload.get(total_len..).unwrap_or(&[]).to_vec();
    Some(sd(Protocol::Elasticsearch, tokens, residual))
}
