//! Spirent AX/4000 Test Block (`ax4000`) reverse decompiler.
//!
//! Standard: Spirent AX/4000 Broadband Test Block (UDP/TCP 3357).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `ax4000` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ax4000(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::ax4000::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Ax4000,
            tokens: String::from("ax4000"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
