//! WAP Wireless Transport Layer Security (WTLS) (`wtls`) reverse decompiler.
//!
//! Standard: OMA/WAP WTLS Specification (WAP-261-WTLS, UDP 2949/9202-9203).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `wtls` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_wtls(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::wtls::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Wtls,
            tokens: String::from("wtls"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
