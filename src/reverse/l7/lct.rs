//! ITU-T H.283 Logical Channel Transport (`lct`) reverse decompiler.
//!
//! Standard: ITU-T Recommendation H.283 (LCT over UDP).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `lct` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_lct(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::lct::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Lct,
            tokens: String::from("lct"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
