//! Smart Message Language (SML) (`sml`) reverse decompiler.
//!
//! Standard: BSI TR-03109 / DIN EN 62056 Smart Message Language (SML v1.04).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `sml` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_sml(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::sml::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Sml,
            tokens: String::from("sml"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
