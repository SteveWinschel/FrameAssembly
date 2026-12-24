//! ZigBee Smart Energy / SCoP Transport (`scop`) reverse decompiler.
//!
//! Standard: ZigBee SCoP (Smart Control Protocol, UDP/TCP 17755-17756, Wireshark packet-scop.c).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `scop` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_scop(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::scop::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Scop,
            tokens: String::from("scop"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
