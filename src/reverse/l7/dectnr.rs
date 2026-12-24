//! DECT-2020 New Radio (NR+) (`dectnr`) reverse decompiler.
//!
//! Standard: ETSI TS 103 636-4 DECT-2020 NR+ MAC/PHY.

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `dectnr` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_dectnr(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::dectnr::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Dectnr,
            tokens: String::from("dectnr"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
