//! Kontiki Delivery Protocol (`kdp`) reverse decompiler.
//!
//! Standard: Kontiki KDP.

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bytes_if, push_flag_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if};
use alloc::string::String;

/// Attempts to dissect a `kdp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_kdp(payload: &[u8]) -> Option<ProtocolDissection> {
    let b0 = *payload.first()?;
    let mut tokens = String::from("kdp");
    let pos = if (b0 & 0x80) == 0 {
        push_if(&mut tokens, "version", b0, 1);
        let tail = core::str::from_utf8(payload.get(1..)?).ok()?;
        let (xml, consumed) = match tail.find("/>") {
            Some(close) => (tail.get(..close + 2)?, 1 + close + 2),
            None => (tail, payload.len()),
        };
        if xml != "<kdp/>" {
            let mut matched_attrs = false;
            if let Some(inner) = xml.strip_prefix("<kdp ").and_then(|s| s.strip_suffix("/>")) {
                let mut rest = inner;
                let mut ch: Option<&str> = None;
                let mut nd: Option<&str> = None;
                if let Some(after_ch) = rest.strip_prefix("channel=\"")
                    && let Some((val, rem)) = after_ch.split_once('"')
                {
                    ch = Some(val);
                    rest = rem.trim_start();
                }
                if let Some(after_nd) = rest.strip_prefix("node=\"")
                    && let Some((val, rem)) = after_nd.split_once('"')
                {
                    nd = Some(val);
                    rest = rem.trim_start();
                }
                if rest.is_empty() && (ch.is_some() || nd.is_some()) {
                    if let Some(v) = ch {
                        push_str_if(&mut tokens, "channelid", v, "\0");
                    }
                    if let Some(v) = nd {
                        push_str_if(&mut tokens, "nodeid", v, "\0");
                    }
                    matched_attrs = true;
                }
            }
            if !matched_attrs {
                push_str_if(&mut tokens, "xmlbody", xml, "<kdp/>");
            }
        }
        consumed
    } else {
        if payload.len() < 12 {
            return None;
        }
        let version = b0 & 0x7F;
        let flags = *payload.get(1)?;
        let frag = c_be_u16(payload, 2)?;
        let seqnum = c_be_u32(payload, 4)?;
        let acknum2 = c_be_u32(payload, 8)?;
        push_if(&mut tokens, "version", version, 1);
        push_flag_if(&mut tokens, "encrypted", (flags & 0x01) != 0);
        push_if(&mut tokens, "flags", flags & !0x01, 0);
        push_if(&mut tokens, "frag", frag, 0);
        push_if(&mut tokens, "seqnum", seqnum, 0);
        push_if(&mut tokens, "acknum2", acknum2, 0);
        let tail = payload.get(12..)?;
        if tail != b"<kdp/>" {
            push_bytes_if(&mut tokens, "body", tail, &[]);
        }
        payload.len()
    };
    Some(ProtocolDissection {
        protocol: Protocol::Kdp,
        tokens,
        residual_payload: payload.get(pos..)?.to_vec(),
        explicit_transport: None,
    })
}
