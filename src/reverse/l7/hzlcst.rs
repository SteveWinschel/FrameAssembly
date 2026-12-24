//! Hazelcast Wire Protocol (`hzlcst`) reverse decompiler.
//!
//! Standard: Hazelcast Binary Wire Protocol Specification (TCP 5701).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `hzlcst` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_hzlcst(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::hzlcst::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Hzlcst,
            tokens: String::from("hzlcst"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
