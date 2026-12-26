//! Open Policy Service Interface (OPSI) (`opsi`) reverse decompiler.
//!
//! Standard: OPSI RADIUS-like telecom policy control spec (Wireshark packet-opsi.c).

use alloc::string::String;
use core::net::Ipv4Addr;

use crate::ast::Protocol;
use crate::reverse::carriers::c_be_u16;
use crate::reverse::l7::is_printable_ascii_str;
use crate::reverse::{ProtocolDissection, push_if, push_ip_if, push_str_if, sd};

/// Attempts to dissect a `opsi` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_opsi(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 8 {
        return None;
    }
    let major = *payload.first()?;
    let minor = *payload.get(1)?;
    let opcode = *payload.get(2)?;
    let hook = *payload.get(3)?;
    let length = c_be_u16(payload, 4)?;
    let sessionid = c_be_u16(payload, 6)?;
    let end = usize::from(length);
    if major == 0 || opcode == 0 || end < 8 || payload.len() < end {
        return None;
    }
    let mut t = String::from("opsi");
    push_if(&mut t, "major", major, 1);
    push_if(&mut t, "minor", minor, 0);
    push_if(&mut t, "opcode", opcode, 1);
    push_if(&mut t, "hook", hook, 0);
    push_if(&mut t, "sessionid", sessionid, 0);
    let mut pos = 8usize;
    let mut iters = 0usize;
    while pos < end {
        if iters >= 64 {
            return None;
        }
        iters += 1;
        let atype = *payload.get(pos)?;
        let alen = usize::from(*payload.get(pos.checked_add(1)?)?);
        if alen < 2 {
            return None;
        }
        let aend = pos.checked_add(alen)?;
        if aend > end {
            return None;
        }
        let aval = payload.get(pos.checked_add(2)?..aend)?;
        match atype {
            1 => {
                let user = is_printable_ascii_str(aval)?;
                push_str_if(&mut t, "username", user, "");
            }
            4 if aval.len() == 4 => {
                let octets: [u8; 4] = aval.try_into().ok()?;
                push_ip_if(
                    &mut t,
                    "nasip",
                    Ipv4Addr::from(octets),
                    Ipv4Addr::UNSPECIFIED,
                );
            }
            _ => return None,
        }
        pos = aend;
    }
    Some(sd(Protocol::Opsi, t, payload.get(end..)?.to_vec()))
}
