//! Pathway Connectivity Pathport DMX-over-Ethernet (`pathport`) reverse decompiler.
//!
//! Standard: Pathway Connectivity Pathport protocol (Wireshark packet-pathport.c).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `pathport` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_pathport(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::pathport::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Pathport,
            tokens: String::from("pathport"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
