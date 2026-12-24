//! Interlink Protocol (`interlink`) reverse decompiler.
//!
//! Standard: Wireshark packet-interlink.c (magic 'IC' UDP framing).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `interlink` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_interlink(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::interlink::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Interlink,
            tokens: String::from("interlink"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
