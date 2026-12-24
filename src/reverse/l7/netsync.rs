//! Monotone Netsync (`netsync`) reverse decompiler.
//!
//! Standard: Monotone Netsync Wire Protocol (TCP 5253).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `netsync` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_netsync(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::netsync::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Netsync,
            tokens: String::from("netsync"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
