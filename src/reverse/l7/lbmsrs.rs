//! 29West LBM Stateful Resolution Service (`lbmsrs`) reverse decompiler.
//!
//! Standard: Informatica Ultra Messaging SRS (RSocket framing over TCP).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `lbmsrs` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_lbmsrs(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::lbmsrs::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Lbmsrs,
            tokens: String::from("lbmsrs"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
