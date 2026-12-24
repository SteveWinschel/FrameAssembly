//! Ipsilon Flow Management Protocol (IFMP) (`ifmp`) reverse decompiler.
//!
//! Standard: RFC 1953 (IANA 101).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `ifmp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ifmp(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l3::ifmp::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Ifmp,
            tokens: String::from("ifmp"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
