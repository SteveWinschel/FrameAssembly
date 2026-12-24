//! Transport Adapter Layer Interface (RFC 3094) (`tali`) reverse decompiler.
//!
//! Standard: RFC 3094 (Tekelec's Transport Adapter Layer Interface).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `tali` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_tali(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::tali::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Tali,
            tokens: String::from("tali"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
