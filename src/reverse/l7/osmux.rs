//! Osmocom Osmux AMR Multiplexing (`osmux`) reverse decompiler.
//!
//! Standard: Osmocom libosmo-netif Osmux Wire Format (UDP 1984).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `osmux` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_osmux(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::osmux::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Osmux,
            tokens: String::from("osmux"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
