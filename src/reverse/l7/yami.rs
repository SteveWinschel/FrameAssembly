//! YAMI4 Messaging Protocol (`yami`) reverse decompiler.
//!
//! Standard: YAMI4 Core Messaging Specification (inspirel.com/yami4).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `yami` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_yami(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::yami::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Yami,
            tokens: String::from("yami"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
