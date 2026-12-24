//! Reliable UDP (RUDP, draft-ietf-sigtran-reliable-udp) (`rudp`) reverse decompiler.
//!
//! Standard: draft-ietf-sigtran-reliable-udp-00 (Cisco/Bova RUDP).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `rudp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_rudp(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::rudp::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Rudp,
            tokens: String::from("rudp"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
