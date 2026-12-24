//! eero Mesh Ethernet Protocol (0x9104) (`eero`) reverse decompiler.
//!
//! Standard: eero Mesh L2 (EtherType 0x9104).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `eero` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_eero(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::eero::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Eero,
            tokens: String::from("eero"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
