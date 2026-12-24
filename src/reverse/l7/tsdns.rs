//! TeamSpeak 3 DNS (TSDNS) (`tsdns`) reverse decompiler.
//!
//! Standard: TeamSpeak 3 TSDNS Server Specification (TCP 41144).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, push_str_if};

/// Attempts to dissect a `tsdns` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_tsdns(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 2 {
        return None;
    }
    let lf = payload.iter().position(|&b| b == b'\n')?;
    let line_raw = payload.get(..lf)?;
    let line_bytes = line_raw.strip_suffix(b"\r").unwrap_or(line_raw);
    let line = core::str::from_utf8(line_bytes).ok()?;
    let residual = payload.get(lf + 1..)?;

    let mut tokens = String::from("tsdns");
    if line.contains(':') {
        push_str_if(&mut tokens, "response", line, "");
    } else {
        push_str_if(&mut tokens, "domain", line, "voice.example.com");
    }

    Some(ProtocolDissection {
        protocol: Protocol::Tsdns,
        tokens,
        residual_payload: residual.to_vec(),
        explicit_transport: None,
    })
}
