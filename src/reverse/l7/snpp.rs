//! Simple Network Paging Protocol v3 (SNPP) (`snpp`) reverse decompiler.
//!
//! Standard: RFC 1861 (<https://datatracker.ietf.org/doc/html/rfc1861>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `snpp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_snpp(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::snpp::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Snpp,
            tokens: String::from("snpp"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
