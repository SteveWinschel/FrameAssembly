//! Open Control Protocol (OCP.1 / AES70) (`ocp1`) reverse decompiler.
//!
//! Standard: AES70-3 OCP.1 (TCP/UDP `65000`).

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};
use alloc::string::{String, ToString};

/// Formats an OCP.1 message type byte.
fn msgtype_name(val: u8) -> String {
    match val {
        0 => String::from("cmdnoresp"),
        1 => String::from("cmdresp"),
        2 => String::from("notification"),
        3 => String::from("response"),
        4 => String::from("keepalive"),
        other => other.to_string(),
    }
}

/// Attempts to dissect an `ocp1` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ocp1(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 10
        || payload.first() != Some(&0x3B)
        || payload.get(1..3) != Some(&[0x00, 0x01])
    {
        return None;
    }
    let syncval = *payload.first()?;
    let version = c_be_u16(payload, 1)?;
    let size_after_sync = usize::try_from(c_be_u32(payload, 3)?).ok()?;
    let end = 1usize.checked_add(size_after_sync)?;
    if end < 10 || end > payload.len() {
        return None;
    }
    let msgtype = *payload.get(7)?;
    let msgcount = c_be_u16(payload, 8)?;
    let body = payload.get(10..end)?;

    let mut t = String::from("ocp1");
    push_if(&mut t, "syncval", syncval, 0x3B);
    push_if(&mut t, "version", version, 1);
    let mt = msgtype_name(msgtype);
    push_str_if(&mut t, "msgtype", &mt, "keepalive");
    push_if(&mut t, "msgcount", msgcount, 1);

    if msgtype == 4 {
        if body.len() == 2 {
            push_if(&mut t, "heartbeat", c_be_u16(body, 0)?, 1000);
        } else if body.len() == 4 {
            push_if(&mut t, "heartbeatms", c_be_u32(body, 0)?, 0);
        }
    } else if body.len() >= 12 {
        push_if(&mut t, "targetono", c_be_u32(body, 4)?, 1);
        push_if(&mut t, "methodlevel", c_be_u16(body, 8)?, 1);
        push_if(&mut t, "methodidx", c_be_u16(body, 10)?, 1);
        push_bytes_if(&mut t, "data", body.get(12..)?, &[]);
    }

    Some(sd(
        Protocol::Ocp1,
        t,
        payload.get(end..).unwrap_or(&[]).to_vec(),
    ))
}
