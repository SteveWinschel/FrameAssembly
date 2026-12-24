//! GSM ip.access Multiplexing (IPA) (`gsmipa`) reverse decompiler.
//!
//! Standard: Osmocom / ip.access A-bis/IP.

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_flag_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if};
use alloc::string::String;
use core::fmt::Write as _;

/// Attempts to dissect a `gsmipa` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_gsmipa(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 3 {
        return None;
    }
    let plen = usize::from(c_be_u16(payload, 0)?);
    let end = 3usize.checked_add(plen)?;
    if end > payload.len() {
        return None;
    }
    let streamid = *payload.get(2)?;
    let mut tokens = String::from("gsmipa");
    let mut pos = 3usize;
    if streamid == 0xFE {
        let ccmtype = *payload.get(3)?;
        pos = 4;
        match ccmtype {
            0x01 => {}
            0x02 => push_flag_if(&mut tokens, "pong", true),
            0x04 => push_flag_if(&mut tokens, "idget", true),
            0x05 => push_flag_if(&mut tokens, "idresp", true),
            0x06 => push_flag_if(&mut tokens, "idack", true),
            other => push_if(&mut tokens, "ccmtype", other, 0x01),
        }
        while pos + 3 <= end {
            let tlen = usize::from(c_be_u16(payload, pos)?);
            if tlen < 2 || pos + 2 + tlen > end {
                break;
            }
            let tag = *payload.get(pos + 2)?;
            let raw = payload.get(pos + 3..pos + 2 + tlen)?;
            let trimmed = raw.strip_suffix(&[0]).unwrap_or(raw);
            let Ok(text) = core::str::from_utf8(trimmed) else {
                break;
            };
            match tag {
                0x00 => push_str_if(&mut tokens, "serialnum", text, "\0"),
                0x01 => push_str_if(&mut tokens, "unitname", text, "\0"),
                _ => break,
            }
            pos += 2 + tlen;
        }
    } else {
        match streamid {
            0x00 => push_flag_if(&mut tokens, "rsl", true),
            0xFF => push_flag_if(&mut tokens, "oml", true),
            0xEE => {
                push_flag_if(&mut tokens, "osmoext", true);
                if let Some(&ext) = payload.get(3)
                    && pos < end
                {
                    let _ = write!(tokens, " extproto {ext}");
                    pos = 4;
                }
            }
            0xFD => push_flag_if(&mut tokens, "sccp", true),
            other => push_if(&mut tokens, "streamid", other, 0xFE),
        }
    }
    Some(ProtocolDissection {
        protocol: Protocol::Gsmipa,
        tokens,
        residual_payload: payload.get(pos..end)?.to_vec(),
        explicit_transport: None,
    })
}
