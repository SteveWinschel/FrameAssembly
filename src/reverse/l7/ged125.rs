//! Cisco GED-125 Protocol (`ged125`) reverse decompiler.
//!
//! Standard: Cisco ICM GED-125 VRU/PG Interface Specification.

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `ged125` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ged125(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::ged125::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Ged125,
            tokens: String::from("ged125"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
