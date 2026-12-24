//! Xerox PARC Universal Packet (PUP) (`pup`) reverse decompiler.
//!
//! Standard: Boggs et al., IEEE Trans. Comm. 1980 (IANA 12).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `pup` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_pup(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l3::pup::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Pup,
            tokens: String::from("pup"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
