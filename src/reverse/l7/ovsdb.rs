//! Open vSwitch Database Management (OVSDB) (`ovsdb`) reverse decompiler.
//!
//! Standard: RFC 7047 (<https://datatracker.ietf.org/doc/html/rfc7047>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `ovsdb` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ovsdb(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::ovsdb::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Ovsdb,
            tokens: String::from("ovsdb"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
