//! iWARP MPA (`iwarpmpa`) reverse decompiler.
//!
//! Standard: RFC 5044 (Marker PDU Aligned Framing for TCP Specification).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `iwarpmpa` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_iwarpmpa(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::iwarpmpa::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Iwarpmpa,
            tokens: String::from("iwarpmpa"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
