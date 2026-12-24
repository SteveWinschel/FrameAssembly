//! ETSI Card Application Toolkit Transport (`cattp`) reverse decompiler.
//!
//! Standard: ETSI TS 102 127 CAT-TP Transport Protocol.

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `cattp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_cattp(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::cattp::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Cattp,
            tokens: String::from("cattp"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
