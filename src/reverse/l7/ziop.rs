//! CORBA Zipped Inter-ORB Protocol (ZIOP) (`ziop`) reverse decompiler.
//!
//! Standard: OMG CORBA ZIOP 1.0 Specification (formal/2011-11-04).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, c_le_u16, c_le_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if};

/// Attempts to dissect a `ziop` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ziop(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 12 {
        return None;
    }
    let mb = payload.get(..4)?;
    if !mb.iter().all(|b| b.is_ascii_graphic()) {
        return None;
    }
    let magic = core::str::from_utf8(mb).ok()?;
    let giopmaj = *payload.get(4)?;
    let giopmin = *payload.get(5)?;
    let flags = *payload.get(6)?;
    let msgtype = *payload.get(7)?;
    if magic != "ZIOP" && (giopmaj != 1 || giopmin > 3 || msgtype > 7) {
        return None;
    }
    let le = (flags & 1) != 0;
    let msgsize = if le {
        c_le_u32(payload, 8)?
    } else {
        c_be_u32(payload, 8)?
    };
    let tail = payload.get(12..)?;
    let has_body = tail.len() >= 6;
    let default_size = if has_body {
        u32::try_from(tail.len()).unwrap_or(u32::MAX)
    } else {
        12
    };

    let mut tokens = String::from("ziop");
    push_str_if(&mut tokens, "magic", magic, "ZIOP");
    push_if(&mut tokens, "giopmaj", giopmaj, 1);
    push_if(&mut tokens, "giopmin", giopmin, 2);
    push_if(&mut tokens, "flags", flags, 0);
    push_if(&mut tokens, "msgtype", msgtype, 0);
    push_if(&mut tokens, "msgsize", msgsize, default_size);

    if has_body {
        let compid = if le {
            c_le_u16(tail, 0)?
        } else {
            c_be_u16(tail, 0)?
        };
        let origlen = if le {
            c_le_u32(tail, 2)?
        } else {
            c_be_u32(tail, 2)?
        };
        let data = tail.get(6..)?;
        let default_orig = u32::try_from(data.len()).unwrap_or(u32::MAX);
        push_if(&mut tokens, "compid", compid, 0);
        push_if(&mut tokens, "origlen", origlen, default_orig);
        push_bytes_if(&mut tokens, "data", data, &[]);
        return Some(ProtocolDissection {
            protocol: Protocol::Ziop,
            tokens,
            residual_payload: Vec::new(),
            explicit_transport: None,
        });
    }

    Some(ProtocolDissection {
        protocol: Protocol::Ziop,
        tokens,
        residual_payload: tail.to_vec(),
        explicit_transport: None,
    })
}
