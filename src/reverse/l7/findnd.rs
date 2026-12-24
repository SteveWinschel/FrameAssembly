//! Find Identification of Network Devices (`findnd`) reverse decompiler.
//!
//! Standard: FIND Device Identification Protocol (UDP 1001).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `findnd` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_findnd(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::findnd::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Findnd,
            tokens: String::from("findnd"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
