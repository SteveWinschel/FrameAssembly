//! SSCOPMCE (ITU-T Q.2111) (`sscopmce`) reverse decompiler.
//!
//! Standard: ITU-T Q.2111 (IANA 128).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `sscopmce` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_sscopmce(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l3::sscopmce::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Sscopmce,
            tokens: String::from("sscopmce"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
