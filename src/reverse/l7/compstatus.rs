//! RSerPool Component Status Protocol (`compstatus`) reverse decompiler.
//!
//! Standard: RSerPool / RSPLIB Component Status Protocol (UDP 2960).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `compstatus` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_compstatus(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::compstatus::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Compstatus,
            tokens: String::from("compstatus"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
