//! Cisco Wireless IDS Capture Protocol (`cwids`) reverse decompiler.
//!
//! Standard: Cisco WLC Wireless IDS Frame Capture (UDP).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `cwids` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_cwids(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::cwids::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Cwids,
            tokens: String::from("cwids"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
