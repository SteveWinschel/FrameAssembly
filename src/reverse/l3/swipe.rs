//! swIPe IP Security Protocol (`swipe`) reverse decompiler.
//!
//! Standard: Ioannidis & Blaze (swIPe, Columbia 1993) / IANA 53.

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `swipe` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_swipe(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l3::swipe::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Swipe,
            tokens: String::from("swipe"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
