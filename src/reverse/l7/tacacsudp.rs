//! Classic TACACS (RFC 1492, UDP 49) (`tacacsudp`) reverse decompiler.
//!
//! Standard: RFC 1492 (An Access Control Protocol, Sometimes Called TACACS).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `tacacsudp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_tacacsudp(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::tacacsudp::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Tacacsudp,
            tokens: String::from("tacacsudp"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
