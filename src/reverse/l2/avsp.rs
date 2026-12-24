//! Arista Vendor Specific Protocol (`avsp`) reverse decompiler.
//!
//! Standard: Arista Metamako / EOS AVSP Timestamping Trailer/Header (EtherType 0xD28B).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `avsp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_avsp(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::avsp::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Avsp,
            tokens: String::from("avsp"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
