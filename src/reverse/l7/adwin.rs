//! ADwin Communication Protocol (`adwin`) reverse decompiler.
//!
//! Standard: Jager ADwin Real-Time DAQ UDP Protocol (UDP 6543).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `adwin` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_adwin(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::adwin::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Adwin,
            tokens: String::from("adwin"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
