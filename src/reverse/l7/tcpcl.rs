//! DTN TCP Convergence Layer (TCPCL v3/v4) (`tcpcl`) reverse decompiler.
//!
//! Standard: RFC 7242 (TCPCL v3) / RFC 9174 (TCPCL v4).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `tcpcl` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_tcpcl(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::tcpcl::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Tcpcl,
            tokens: String::from("tcpcl"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
