//! AppleTalk Name Binding Protocol (over UDP) (`atnbp`) reverse decompiler.
//!
//! Standard: Inside AppleTalk 2nd Ed. (NBP over UDP/DDP).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `atnbp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_atnbp(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::atnbp::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Atnbp,
            tokens: String::from("atnbp"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
