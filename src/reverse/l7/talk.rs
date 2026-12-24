//! BSD Talk v1 Control Protocol (`talk`) reverse decompiler.
//!
//! Standard: BSD 4.2 talkd(8) (<https://man.openbsd.org/talkd.8>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `talk` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_talk(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::talk::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Talk,
            tokens: String::from("talk"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
