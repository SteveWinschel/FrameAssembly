//! Kermit File Transfer Protocol (`kermit`) reverse decompiler.
//!
//! Standard: RFC 2839 / Columbia Kermit Spec (<https://www.kermitproject.org/kproto.pdf>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `kermit` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_kermit(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::kermit::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Kermit,
            tokens: String::from("kermit"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
