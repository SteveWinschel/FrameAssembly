//! D-Bus Wire Protocol (`dbus`) reverse decompiler.
//!
//! Standard: freedesktop.org D-Bus Specification v0.41.

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u32, c_le_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Attempts to dissect a `dbus` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_dbus(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 16 {
        return None;
    }
    let le = match payload[0] {
        b'l' => true,
        b'B' => false,
        _ => return None,
    };
    let msgtype = payload[1];
    let flags = payload[2];
    let version = payload[3];
    if !(1..=4).contains(&msgtype) || version != 1 {
        return None;
    }
    let bodylen = if le {
        c_le_u32(payload, 4)?
    } else {
        c_be_u32(payload, 4)?
    };
    let serial = if le {
        c_le_u32(payload, 8)?
    } else {
        c_be_u32(payload, 8)?
    };
    let fieldslen = if le {
        c_le_u32(payload, 12)?
    } else {
        c_be_u32(payload, 12)?
    };
    let end = 16usize.checked_add(usize::try_from(bodylen).ok()?)?;
    let body = payload.get(16..end)?;

    let mut t = String::from("dbus");
    push_str_if(&mut t, "endian", if le { "l" } else { "B" }, "l");
    push_if(&mut t, "msgtype", msgtype, 1);
    push_if(&mut t, "flags", flags, 0);
    push_if(&mut t, "serial", serial, 1);
    push_if(&mut t, "fieldslen", fieldslen, 0);
    push_bytes_if(&mut t, "body", body, &[]);
    Some(sd(
        Protocol::Dbus,
        t,
        payload.get(end..).unwrap_or(&[]).to_vec(),
    ))
}
