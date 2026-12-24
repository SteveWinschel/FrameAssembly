//! Digium TDMoE Protocol (0xD00D) (`tdmoe`) reverse decompiler.
//!
//! Standard: Digium/Asterisk DAHDI TDMoE (EtherType 0xD00D).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `tdmoe` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_tdmoe(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::tdmoe::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Tdmoe,
            tokens: String::from("tdmoe"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
