//! ILDA Digital Network (`idn`) reverse decompiler.
//!
//! Standard: ILDA Digital Network Stream Specification (IDN-Hello, UDP 7255).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `idn` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_idn(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::idn::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Idn,
            tokens: String::from("idn"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
