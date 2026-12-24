//! Application Configuration Access Protocol (ACAP) (`acap`) reverse decompiler.
//!
//! Standard: RFC 2244.

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::push_str_if;
use alloc::string::String;

/// Attempts to dissect a `acap` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_acap(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::acap::DEFAULT_BODY;
    if payload.len() >= def.len() && payload.get(..def.len()) == Some(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Acap,
            tokens: String::from("acap"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    let crlf = payload.windows(2).position(|w| w == b"\r\n")?;
    let line = core::str::from_utf8(payload.get(..crlf)?).ok()?;
    let (tag, rest) = line.split_once(' ')?;
    let mut parts = rest.splitn(5, ' ');
    let cmd = parts.next()?;
    let mut tokens = String::from("acap");
    push_str_if(&mut tokens, "tag", tag, "*");
    push_str_if(&mut tokens, "command", cmd, "ACAP");
    if let Some(ds) = parts.next() {
        if let Some(stripped) = ds.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
            push_str_if(&mut tokens, "text", stripped, "");
        } else {
            push_str_if(&mut tokens, "dataset", ds, "");
            if let Some(en) = parts.next() {
                push_str_if(&mut tokens, "entry", en, "");
                if let Some(at) = parts.next() {
                    push_str_if(&mut tokens, "attr", at, "");
                    if let Some(tx) = parts.next() {
                        let clean = tx
                            .strip_prefix('"')
                            .and_then(|s| s.strip_suffix('"'))
                            .unwrap_or(tx);
                        push_str_if(&mut tokens, "text", clean, "");
                    }
                }
            }
        }
    }
    Some(ProtocolDissection {
        protocol: Protocol::Acap,
        tokens,
        residual_payload: payload.get(crlf + 2..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
