//! 3GPP Nb Interface RTP Multiplex (`nbrtpmux`) reverse decompiler.
//!
//! Standard: 3GPP TS 29.414 (Nb Interface Data Transport / RTP Multiplexing).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `nbrtpmux` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_nbrtpmux(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::nbrtpmux::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Nbrtpmux,
            tokens: String::from("nbrtpmux"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
