//! Chaosnet (CHAOS) (`chaos`) reverse decompiler.
//!
//! Standard: MIT AI Memo 628 / Moon 1981 (IANA 16 / EtherType 0x0804).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `chaos` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_chaos(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l3::chaos::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Chaos,
            tokens: String::from("chaos"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
