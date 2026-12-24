//! Apache ActiveMQ OpenWire (`openwire`) reverse decompiler.
//!
//! Standard: Apache ActiveMQ OpenWire v12 Wire Format Specification.

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `openwire` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_openwire(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::openwire::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Openwire,
            tokens: String::from("openwire"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
