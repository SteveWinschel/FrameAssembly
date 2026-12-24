//! ZRTP Media Path Key Negotiation (RFC 6189) (`zrtp`) reverse decompiler.
//!
//! Standard: RFC 6189 (ZRTP: Media Path Key Agreement for Unicast SRTP).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `zrtp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_zrtp(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::zrtp::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Zrtp,
            tokens: String::from("zrtp"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
