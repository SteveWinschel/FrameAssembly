//! MIT Roofnet Mesh Protocol (0x0641..0x0645) (`roofnet`) reverse decompiler.
//!
//! Standard: MIT Roofnet (EtherType 0x0641).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `roofnet` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_roofnet(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::roofnet::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Roofnet,
            tokens: String::from("roofnet"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
