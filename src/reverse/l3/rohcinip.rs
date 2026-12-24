//! ROHC over IP/IPsec (RFC 5856/5858) (`rohcinip`) reverse decompiler.
//!
//! Standard: RFC 5856 / RFC 5858 (IANA 142).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `rohcinip` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_rohcinip(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l3::rohcinip::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Rohcinip,
            tokens: String::from("rohcinip"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
