//! Eudora POP Password Change Protocol (`poppassd`) reverse decompiler.
//!
//! Standard: poppassd de facto RFC spec (<https://www.ietf.org/archive/id/draft-gellens-password-00.txt>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `poppassd` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_poppassd(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::poppassd::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Poppassd,
            tokens: String::from("poppassd"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
