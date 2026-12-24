//! Internet Fibre Channel Protocol (iFCP) (`ifcp`) reverse decompiler.
//!
//! Standard: RFC 4172 (TCP port 3420).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `ifcp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ifcp(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::ifcp::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Ifcp,
            tokens: String::from("ifcp"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
