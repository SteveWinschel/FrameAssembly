//! Microsoft DeskTop PassThrough Protocol (`dtpt`) reverse decompiler.
//!
//! Standard: Microsoft ActiveSync DTPT Protocol (TCP 5721).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `dtpt` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_dtpt(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::dtpt::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Dtpt,
            tokens: String::from("dtpt"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
