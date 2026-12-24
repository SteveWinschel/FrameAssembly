//! ITU-T H.245 Multimedia Control (`h245`) reverse decompiler.
//!
//! Standard: ITU-T Recommendation H.245 (Control Protocol for Multimedia Communication).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `h245` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_h245(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::h245::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::H245,
            tokens: String::from("h245"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
