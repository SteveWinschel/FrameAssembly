//! FiveCo Legacy Register Access Protocol (`fivecolegacy`) reverse decompiler.
//!
//! Standard: FiveCo Legacy Register Access spec (UDP 7010 / TCP 8004,8010).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `fivecolegacy` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_fivecolegacy(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::fivecolegacy::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Fivecolegacy,
            tokens: String::from("fivecolegacy"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
