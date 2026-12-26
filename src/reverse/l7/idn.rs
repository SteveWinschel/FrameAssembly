//! ILDA Digital Network (`idn`) reverse decompiler.
//!
//! Standard: ILDA Digital Network Stream Specification (IDN-Hello, UDP 7255).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32};
use crate::reverse::{ProtocolDissection, push_hex, push_if, push_str_if, sd};

/// Attempts to dissect an `idn` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_idn(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 4 {
        return None;
    }
    let command = *payload.first()?;
    let flags = *payload.get(1)?;
    let sequence = c_be_u16(payload, 2)?;
    let mut out = String::from("idn");
    push_hex(&mut out, "command", u64::from(command), 0x10, 2);
    push_hex(&mut out, "flags", u64::from(flags), 0, 2);
    push_if(&mut out, "sequence", sequence, 1);

    let rest = payload.get(4..)?;
    let consumed = if rest.len() == 20 {
        let end = rest.iter().position(|&b| b == 0).unwrap_or(20);
        if let Ok(unitname) = core::str::from_utf8(rest.get(..end)?) {
            push_str_if(&mut out, "unitname", unitname, "");
            24usize
        } else {
            4usize
        }
    } else if (rest.len() == 10 || rest.len() == 30) && *rest.get(2)? <= 63 {
        let totalsize = c_be_u16(rest, 0)?;
        let channelid = *rest.get(2)?;
        let chunktype = *rest.get(3)?;
        let timestamp = c_be_u32(rest, 4)?;
        let serviceid = *rest.get(8)?;
        let servicemode = *rest.get(9)?;
        push_if(&mut out, "totalsize", totalsize, 0);
        push_if(&mut out, "channelid", channelid, 0);
        push_if(&mut out, "chunktype", chunktype, 0);
        push_if(&mut out, "timestamp", timestamp, 0);
        push_if(&mut out, "serviceid", serviceid, 0);
        push_if(&mut out, "servicemode", servicemode, 0);
        if rest.len() == 30 {
            let name_raw = rest.get(10..30)?;
            let end = name_raw.iter().position(|&b| b == 0).unwrap_or(20);
            if let Ok(unitname) = core::str::from_utf8(name_raw.get(..end)?) {
                push_str_if(&mut out, "unitname", unitname, "");
                34usize
            } else {
                14usize
            }
        } else {
            14usize
        }
    } else {
        4usize
    };
    Some(sd(
        Protocol::Idn,
        out,
        payload.get(consumed..).unwrap_or(&[]).to_vec(),
    ))
}
