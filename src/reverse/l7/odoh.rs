//! Oblivious DNS over HTTPS (ODoH) (`odoh`) reverse decompiler.
//!
//! Standard: RFC 9230 (<https://datatracker.ietf.org/doc/html/rfc9230>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `odoh` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_odoh(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::odoh::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Odoh,
            tokens: String::from("odoh"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
