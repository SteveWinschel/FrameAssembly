//! GigE Vision Streaming Protocol (`gvsp`) reverse decompiler.
//!
//! Standard: AIA GigE Vision Standard 2.0 (GVSP, UDP 20202).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `gvsp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_gvsp(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::gvsp::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Gvsp,
            tokens: String::from("gvsp"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
