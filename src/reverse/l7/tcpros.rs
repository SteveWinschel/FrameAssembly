//! ROS 1 TCPROS Transport Protocol (`tcpros`) reverse decompiler.
//!
//! Standard: ROS 1 TCPROS Specification (wiki.ros.org/ROS/TCPROS).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `tcpros` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_tcpros(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::tcpros::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Tcpros,
            tokens: String::from("tcpros"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
