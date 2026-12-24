//! Microsoft DirectPlay 8 Protocol (`dpnet`) reverse decompiler.
//!
//! Standard: Microsoft DirectPlay 8 Networking Protocol (UDP 6073).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `dpnet` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_dpnet(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::dpnet::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Dpnet,
            tokens: String::from("dpnet"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
