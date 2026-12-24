//! CP2179 SCADA Protocol (`cp2179`) reverse decompiler.
//!
//! Standard: CP2179 SCADA RTU-Master Protocol.

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `cp2179` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_cp2179(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::cp2179::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Cp2179,
            tokens: String::from("cp2179"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
