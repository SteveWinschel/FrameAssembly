//! Juniper NetScreen Redundancy Protocol (0x8133) (`nsrp`) reverse decompiler.
//!
//! Standard: Juniper ScreenOS NSRP (EtherType 0x8133).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `nsrp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_nsrp(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::nsrp::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Nsrp,
            tokens: String::from("nsrp"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
