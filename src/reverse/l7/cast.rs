//! CAST Client Control Protocol (`cast`) reverse decompiler.
//!
//! Standard: Open CAST Client Control Protocol (TCP 4224).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `cast` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_cast(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::cast::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Cast,
            tokens: String::from("cast"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
