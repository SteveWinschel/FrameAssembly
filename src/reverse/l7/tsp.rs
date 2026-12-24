//! BSD Time Synchronization Protocol (timed) (`tsp`) reverse decompiler.
//!
//! Standard: BSD timed(8) Time Synchronization Protocol (UDP 525).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `tsp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_tsp(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::tsp::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Tsp,
            tokens: String::from("tsp"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
