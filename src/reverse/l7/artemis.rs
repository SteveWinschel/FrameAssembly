//! Apache ActiveMQ Artemis Core Protocol (`artemis`) reverse decompiler.
//!
//! Standard: Apache ActiveMQ Artemis Core Wire Protocol (TCP 5445).

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::{c_be_u16, c_be_u32, c_be_u64};
use crate::reverse::{push_hex, push_if, push_str_if};
use alloc::string::String;

/// Attempts to dissect a `artemis` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_artemis(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 13 {
        return None;
    }
    let length = c_be_u32(payload, 0)? as usize;
    let end = 4usize.checked_add(length)?.min(payload.len());
    if length < 9 || payload.len() < 4 + length {
        return None;
    }
    let pkttype = *payload.get(4)?;
    let channelid = c_be_u64(payload, 5)?;
    let mut tokens = String::from("artemis");
    push_hex(&mut tokens, "pkttype", u64::from(pkttype), 0x47, 2);
    push_if(&mut tokens, "channelid", channelid, 0);
    if length >= 17 {
        push_if(&mut tokens, "ttlval", c_be_u64(payload, 13)?, 0);
        let names = ["sessionname", "queue", "username", "password", "clientid"];
        let mut pos = 21usize;
        for name in names {
            if pos >= end {
                break;
            }
            let present = *payload.get(pos)?;
            pos += 1;
            if present == 1 && pos + 2 <= end {
                let slen = usize::from(c_be_u16(payload, pos)?);
                pos += 2;
                if let Some(sb) = payload.get(pos..pos.checked_add(slen)?)
                    && let Ok(s) = core::str::from_utf8(sb)
                {
                    push_str_if(&mut tokens, name, s, "");
                }
                pos += slen;
            }
        }
    }
    Some(ProtocolDissection {
        protocol: Protocol::Artemis,
        tokens,
        residual_payload: payload.get(end..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
