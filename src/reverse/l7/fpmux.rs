//! Huawei FP Multiplexing Header (`fpmux`) reverse decompiler.
//!
//! Standard: Huawei Iub/FP Multiplexing Header over UDP.

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `fpmux` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_fpmux(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::fpmux::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Fpmux,
            tokens: String::from("fpmux"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
