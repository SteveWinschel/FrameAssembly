//! Cisco ERSPAN Type III Marker Packet (`erspanmarker`) reverse decompiler.
//!
//! Standard: Cisco ERSPAN3 Marker Packet Header.

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `erspanmarker` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_erspanmarker(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::erspanmarker::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Erspanmarker,
            tokens: String::from("erspanmarker"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
