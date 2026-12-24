//! Plan 9 IL Transport Protocol (`il`) reverse decompiler.
//!
//! Standard: Presotto & Winterbottom, Plan 9 IL (IANA 40).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `il` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_il(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l3::il::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Il,
            tokens: String::from("il"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
