//! Mindspeed CSM Encapsulation Protocol (`csmencaps`) reverse decompiler.
//!
//! Standard: Mindspeed CSM_ENCAPS VoIP DSP Control (EtherType 0x889B).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `csmencaps` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_csmencaps(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::csmencaps::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Csmencaps,
            tokens: String::from("csmencaps"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
