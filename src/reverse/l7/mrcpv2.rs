//! Media Resource Control Protocol v2 (`mrcpv2`) reverse decompiler.
//!
//! Standard: RFC 6787.

use crate::ast::Protocol;
use crate::reverse::carriers::push_flag_if;
use crate::reverse::{ProtocolDissection, push_if, push_str_if};
use alloc::string::String;
use core::fmt::Write as _;

/// Attempts to dissect a `mrcpv2` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_mrcpv2(payload: &[u8]) -> Option<ProtocolDissection> {
    let text = core::str::from_utf8(payload).ok()?;
    let rest = text.strip_prefix("MRCP/2.0 ")?;
    let (len_s, after_len) = rest.split_once(' ')?;
    let msg_len: usize = len_s.parse().ok()?;
    if msg_len > payload.len() {
        return None;
    }
    let msg = text.get(..msg_len)?;
    let (hdr_part, body) = msg.split_once("\r\n\r\n")?;
    let mut lines = hdr_part.split("\r\n");
    let first = lines.next()?;
    let mut f_parts = first.split(' ');
    let _ver = f_parts.next()?;
    let _len = f_parts.next()?;
    let p2 = f_parts.next()?;
    let p3 = f_parts.next()?;
    let mut tokens = String::from("mrcpv2");
    if let Ok(reqid) = p2.parse::<u32>()
        && let Ok(status) = p3.parse::<u16>()
    {
        let _ = write!(tokens, " status {status}");
        push_if(&mut tokens, "reqid", reqid, 1);
    } else {
        match p2 {
            "STOP" => {}
            "SPEAK" => push_flag_if(&mut tokens, "speak", true),
            "RECOGNIZE" => push_flag_if(&mut tokens, "recognize", true),
            "DEFINE-GRAMMAR" => push_flag_if(&mut tokens, "definegrammar", true),
            "GET-PARAMS" => push_flag_if(&mut tokens, "getparams", true),
            "SET-PARAMS" => push_flag_if(&mut tokens, "setparams", true),
            "BARGE-IN-OCCURRED" => push_flag_if(&mut tokens, "bargein", true),
            other => push_str_if(&mut tokens, "method", other, "STOP"),
        }
        let reqid: u32 = p3.parse().ok()?;
        push_if(&mut tokens, "reqid", reqid, 1);
    }
    let _ = after_len;
    for line in lines {
        if let Some(v) = line.strip_prefix("Channel-Identifier: ") {
            push_str_if(&mut tokens, "channelid", v, "1@speechrecog");
        } else if let Some(v) = line.strip_prefix("Content-Type: ") {
            push_str_if(&mut tokens, "contenttype", v, "\0");
        }
    }
    if !body.is_empty() {
        push_str_if(&mut tokens, "body", body, "");
    }
    Some(ProtocolDissection {
        protocol: Protocol::Mrcpv2,
        tokens,
        residual_payload: payload.get(msg_len..)?.to_vec(),
        explicit_transport: None,
    })
}
