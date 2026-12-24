//! IEN 116 Host Name Server (`nameserver`) reverse decompiler.
//!
//! Standard: IEN 116 (<https://www.rfc-editor.org/ien/ien116.txt>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `nameserver` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_nameserver(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::nameserver::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Nameserver,
            tokens: String::from("nameserver"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
