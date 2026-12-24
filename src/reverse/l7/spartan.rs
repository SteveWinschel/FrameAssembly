//! Spartan Protocol (`spartan`) reverse decompiler.
//!
//! Standard: Spartan Protocol Specification (<https://spartan.mozz.us/>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `spartan` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_spartan(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::spartan::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Spartan,
            tokens: String::from("spartan"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
