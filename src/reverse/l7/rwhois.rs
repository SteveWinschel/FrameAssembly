//! Referral Whois (RWhois v1.5) (`rwhois`) reverse decompiler.
//!
//! Standard: RFC 2167 (<https://datatracker.ietf.org/doc/html/rfc2167>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `rwhois` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_rwhois(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::rwhois::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Rwhois,
            tokens: String::from("rwhois"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
