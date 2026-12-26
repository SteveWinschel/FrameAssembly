//! Apache ActiveMQ OpenWire (`openwire`) reverse decompiler.
//!
//! Standard: Apache ActiveMQ OpenWire v12 Wire Format Specification.

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u32, push_bool_if, push_bytes_if};
use crate::reverse::l7::is_printable_ascii_str;
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Attempts to dissect a `openwire` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_openwire(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 17 {
        return None;
    }
    let length = c_be_u32(payload, 0)?;
    let command = *payload.get(4)?;
    let magic = is_printable_ascii_str(payload.get(5..13)?)?;
    if magic != "ActiveMQ" {
        return None;
    }
    let version = c_be_u32(payload, 13)?;
    let mut t = String::from("openwire");
    push_if(&mut t, "command", command, 1);
    push_str_if(&mut t, "magic", magic, "ActiveMQ");
    push_if(&mut t, "version", version, 12);
    if length >= 21 {
        let total = 5usize.checked_add(usize::try_from(length).ok()?)?;
        if payload.len() < total {
            return None;
        }
        let cmdid = c_be_u32(payload, 17)?;
        let flags = *payload.get(21)?;
        let corrid = c_be_u32(payload, 22)?;
        let data = payload.get(26..total)?;
        push_if(&mut t, "cmdid", cmdid, 0);
        push_bool_if(&mut t, "respreq", (flags & 0x01) != 0, false);
        push_bool_if(&mut t, "tight", (flags & 0x02) != 0, false);
        push_bool_if(&mut t, "cache", (flags & 0x04) != 0, false);
        push_if(&mut t, "corrid", corrid, 0);
        push_bytes_if(&mut t, "data", data, &[]);
        return Some(sd(Protocol::Openwire, t, payload.get(total..)?.to_vec()));
    }
    if length != 12 {
        return None;
    }
    Some(sd(Protocol::Openwire, t, payload.get(17..)?.to_vec()))
}
