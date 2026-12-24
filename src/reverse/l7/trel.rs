//! Thread Radio Encapsulation Link (TREL) (`trel`) reverse decompiler.
//!
//! Standard: Thread 1.3+ TREL Specification (openthread.io).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `trel` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_trel(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::trel::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Trel,
            tokens: String::from("trel"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
