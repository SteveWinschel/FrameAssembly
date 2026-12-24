//! ENEA LINX over TCP (`linxtcp`) reverse decompiler.
//!
//! Standard: ENEA LINX Open-Source IPC Protocol over TCP (BSD/GPL).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `linxtcp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_linxtcp(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::linxtcp::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Linxtcp,
            tokens: String::from("linxtcp"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
