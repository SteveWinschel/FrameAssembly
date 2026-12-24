//! Fortinet FGCP Cluster HeartBeat (`fgcphb`) reverse decompiler.
//!
//! Standard: Fortinet FortiGate Cluster Protocol HeartBeat (EtherType 0x8890).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `fgcphb` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_fgcphb(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::fgcphb::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Fgcphb,
            tokens: String::from("fgcphb"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
