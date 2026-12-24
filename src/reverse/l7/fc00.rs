//! cjdns CryptoAuth (fc00) Handshake (`fc00`) reverse decompiler.
//!
//! Standard: cjdns CryptoAuth Wire Protocol.

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `fc00` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_fc00(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::fc00::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Fc00,
            tokens: String::from("fc00"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
