//! Broadcom/Bosch BRP Protocol (`brp`) reverse decompiler.
//!
//! Standard: Wireshark BRP UDP Dissector (packet-brp.c).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `brp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_brp(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::brp::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Brp,
            tokens: String::from("brp"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
