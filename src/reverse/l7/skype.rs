//! Legacy Skype Protocol (`skype`) reverse decompiler.
//!
//! Standard: Legacy Skype wire format (Wireshark packet-skype.c).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `skype` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_skype(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::skype::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Skype,
            tokens: String::from("skype"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
