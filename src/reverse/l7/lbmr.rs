//! 29West LBM Topic Resolution (`lbmr`) reverse decompiler.
//!
//! Standard: Informatica Ultra Messaging (29West) LBMR Wire Protocol (UDP 12965).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `lbmr` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_lbmr(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::lbmr::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Lbmr,
            tokens: String::from("lbmr"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
