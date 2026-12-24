//! PacketCable Lawful Intercept (PCLI) (`pcli`) reverse decompiler.
//!
//! Standard: PacketCable 1.5/2.0 Electronic Surveillance (PKT-SP-ESP).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `pcli` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_pcli(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::pcli::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Pcli,
            tokens: String::from("pcli"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
