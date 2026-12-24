//! Syslog over TLS (`syslogtls`) reverse decompiler.
//!
//! Standard: RFC 5425 (<https://datatracker.ietf.org/doc/html/rfc5425>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `syslogtls` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_syslogtls(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::syslogtls::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Syslogtls,
            tokens: String::from("syslogtls"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
