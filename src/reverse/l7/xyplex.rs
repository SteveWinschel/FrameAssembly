//! Xyplex Terminal Server Protocol (`xyplex`) reverse decompiler.
//!
//! Standard: Xyplex UDP 173 (Wireshark packet-xyplex.c).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `xyplex` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_xyplex(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::xyplex::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Xyplex,
            tokens: String::from("xyplex"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
