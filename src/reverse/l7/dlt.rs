//! AUTOSAR Diagnostic Log and Trace (`dlt`) reverse decompiler.
//!
//! Standard: AUTOSAR R20-11 Diagnostic Log and Trace (DLT) (UDP/TCP 3490).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `dlt` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_dlt(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::dlt::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Dlt,
            tokens: String::from("dlt"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
