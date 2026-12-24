//! Aruba Real-Time Location System (RTLS) (`rtls`) reverse decompiler.
//!
//! Standard: Aruba/HPE RTLS Server Protocol Specification (v2/v3).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `rtls` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_rtls(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::rtls::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Rtls,
            tokens: String::from("rtls"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
