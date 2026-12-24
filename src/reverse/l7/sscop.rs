//! ITU-T Q.2110 SSCOP over UDP (`sscop`) reverse decompiler.
//!
//! Standard: ITU-T Recommendation Q.2110 (SSCOP).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `sscop` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_sscop(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::sscop::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Sscop,
            tokens: String::from("sscop"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
