//! NATO ACP 142 P_Mul Reliable Multicast (`pmul`) reverse decompiler.
//!
//! Standard: NATO ACP 142 (P_Mul Protocol for Multicast Transfer).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `pmul` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_pmul(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::pmul::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Pmul,
            tokens: String::from("pmul"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
