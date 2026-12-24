//! DTCP-IP Content Protection Protocol (`dtcpip`) reverse decompiler.
//!
//! Standard: DTLA DTCP-IP Specification (TCP).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `dtcpip` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_dtcpip(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::dtcpip::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Dtcpip,
            tokens: String::from("dtcpip"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
