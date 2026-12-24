//! NetQuake Game Protocol (`quake`) reverse decompiler.
//!
//! Standard: id Software NetQuake UDP Protocol (UDP 26000).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_hex, push_if, push_str_if};

/// Attempts to dissect a `quake` UDP payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_quake(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 4 {
        return None;
    }
    let flags = c_be_u16(payload, 0)?;
    if (flags & 0x8000) == 0 && ((flags & 0xff00) != 0 || flags == 0) {
        return None;
    }
    let total_len = usize::from(c_be_u16(payload, 2)?);
    if total_len < 4 || total_len > payload.len() {
        return None;
    }
    let body = payload.get(4..total_len)?;

    let mut tokens = String::from("quake");
    push_hex(&mut tokens, "netflags", u64::from(flags), 0x8000, 4);

    let mut pos = 0usize;
    if (flags & 0x8000) != 0 {
        let qcode = *body.get(pos)?;
        pos += 1;
        push_if(&mut tokens, "qcode", qcode, 1);
        match qcode {
            1 => {
                let rest = body.get(pos..)?;
                let nul = rest.iter().position(|&b| b == 0)?;
                let gname = core::str::from_utf8(rest.get(..nul)?).ok()?;
                let qver = *rest.get(nul + 1)?;
                push_str_if(&mut tokens, "gamename", gname, "QUAKE");
                push_if(&mut tokens, "qver", qver, 3);
                pos = pos.checked_add(nul + 2)?;
            }
            3 => {
                push_if(&mut tokens, "playeridx", *body.get(pos)?, 0);
                pos += 1;
            }
            4 => {
                let rest = body.get(pos..)?;
                let nul = rest.iter().position(|&b| b == 0)?;
                let rname = core::str::from_utf8(rest.get(..nul)?).ok()?;
                push_str_if(&mut tokens, "rulename", rname, "");
                pos = pos.checked_add(nul + 1)?;
            }
            _ => {}
        }
    } else if body.len() >= 4 {
        push_if(&mut tokens, "qseq", c_be_u32(body, 0)?, 0);
        pos = 4;
    }

    if let Some(extra) = body.get(pos..) {
        push_bytes_if(&mut tokens, "bodyhex", extra, &[]);
    }

    Some(ProtocolDissection {
        protocol: Protocol::Quake,
        tokens,
        residual_payload: payload.get(total_len..)?.to_vec(),
        explicit_transport: None,
    })
}
