//! Secure RTCP (RFC 3711 SRTCP) (`srtcp`) reverse decompiler.
//!
//! Standard: RFC 3711 (The Secure Real-time Transport Protocol - SRTCP).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `srtcp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_srtcp(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::srtcp::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Srtcp,
            tokens: String::from("srtcp"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
