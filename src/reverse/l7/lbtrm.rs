//! 29West LBT Reliable Multicast (`lbtrm`) reverse decompiler.
//!
//! Standard: Informatica Ultra Messaging LBT-RM Wire Protocol (UDP 14400).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `lbtrm` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_lbtrm(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::lbtrm::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Lbtrm,
            tokens: String::from("lbtrm"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
