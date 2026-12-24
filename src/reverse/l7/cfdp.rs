//! CCSDS File Delivery Protocol (`cfdp`) reverse decompiler.
//!
//! Standard: CCSDS 727.0-B-5 File Delivery Protocol (CFDP).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `cfdp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_cfdp(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::cfdp::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Cfdp,
            tokens: String::from("cfdp"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
