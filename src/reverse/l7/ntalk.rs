//! BSD New Talk (ntalk) Control Protocol (`ntalk`) reverse decompiler.
//!
//! Standard: BSD 4.3 ntalkd(8) (<https://man.openbsd.org/talkd.8>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `ntalk` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ntalk(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::ntalk::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Ntalk,
            tokens: String::from("ntalk"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
