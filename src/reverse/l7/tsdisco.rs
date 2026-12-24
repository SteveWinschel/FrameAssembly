//! Tailscale Magicsock Disco Protocol (`tsdisco`) reverse decompiler.
//!
//! Standard: Tailscale Open-Source disco/disco.go (<https://github.com/tailscale/tailscale/blob/main/disco/disco.go>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `tsdisco` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_tsdisco(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::tsdisco::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Tsdisco,
            tokens: String::from("tsdisco"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
