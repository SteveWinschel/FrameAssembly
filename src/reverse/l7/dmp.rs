//! Direct Message Profile (STANAG 4406 Annex E) (`dmp`) reverse decompiler.
//!
//! Standard: NATO STANAG 4406 Annex E (UDP `5031`).

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bool_if};
use crate::reverse::{ProtocolDissection, bytes_to_hex_lower, push_if, push_str_if, sd};
use alloc::string::{String, ToString};
use core::fmt::Write as _;

/// Default 14-byte zero payload tail.
const DEFAULT_DATA: &[u8] = &[0; 14];

/// Formats a DMP content type code.
fn content_type_name(val: u8) -> String {
    match val {
        0 => String::from("message"),
        1 => String::from("report"),
        2 => String::from("notif"),
        3 => String::from("ack"),
        other => other.to_string(),
    }
}

/// Formats a DMP message type code.
fn msgtype_name(val: u8) -> &'static str {
    match val {
        1 => "project",
        2 => "exercise",
        3 => "drill",
        _ => "operation",
    }
}

/// Formats a DMP precedence code.
fn prec_name(val: u8) -> &'static str {
    match val {
        1 => "routine",
        2 => "priority",
        3 => "immediate",
        4 => "flash",
        5 => "override",
        _ => "deferred",
    }
}

/// Attempts to dissect a `dmp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_dmp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 16 || payload.first().is_none_or(|b| (b >> 3) != 0x1D) {
        return None;
    }

    let def = crate::builders::l7::dmp::DEFAULT_BODY;
    if payload.len() >= def.len() && payload.get(..def.len()) == Some(def) {
        return Some(sd(
            Protocol::Dmp,
            String::from("dmp"),
            payload.get(def.len()..)?.to_vec(),
        ));
    }

    let b1 = *payload.get(1)?;
    let b2 = *payload.get(2)?;
    let version = (b1 >> 4) & 0x07;
    let hopcount = b1 & 0x07;
    let addr_ext = (b2 & 0x10) != 0;
    let use_csum = (b2 & 0x08) != 0;
    let ctype = b2 & 0x03;
    let msgid = c_be_u16(payload, 3)?;
    let subtime = c_be_u16(payload, 5)?;
    let b7 = *payload.get(7)?;
    let b8 = *payload.get(8)?;

    let mut t = String::from("dmp");
    push_if(&mut t, "version", version, 1);
    push_if(&mut t, "hopcount", hopcount, 0);
    push_str_if(
        &mut t,
        "addrencoding",
        if addr_ext { "extended" } else { "direct" },
        "direct",
    );
    push_bool_if(&mut t, "usechecksum", use_csum, false);
    let ct = content_type_name(ctype);
    push_str_if(&mut t, "contenttype", &ct, "message");
    push_if(&mut t, "msgid", msgid, 0);
    push_if(&mut t, "subtime", subtime, 0);
    push_str_if(
        &mut t,
        "msgtype",
        msgtype_name((b7 >> 4) & 0x03),
        "operation",
    );
    push_str_if(&mut t, "precedence", prec_name(b7 & 0x07), "deferred");
    push_if(&mut t, "secclass", (b8 >> 4) & 0x07, 0);
    push_if(&mut t, "secpolicy", b8 & 0x07, 0);

    let end = if payload.len() >= 18 {
        let data = payload.get(18..)?;
        if data != DEFAULT_DATA {
            let _ = write!(t, " data \"{}\"", bytes_to_hex_lower(data));
        }
        payload.len()
    } else {
        payload.len()
    };

    Some(sd(
        Protocol::Dmp,
        t,
        payload.get(end..).unwrap_or(&[]).to_vec(),
    ))
}
