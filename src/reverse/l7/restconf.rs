//! RESTCONF (YANG over HTTP) (`restconf`) reverse decompiler.
//!
//! Standard: RFC 8040 (<https://datatracker.ietf.org/doc/html/rfc8040>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `restconf` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_restconf(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::restconf::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Restconf,
            tokens: String::from("restconf"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
