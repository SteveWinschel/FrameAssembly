//! AX/4000 Test Block (`ax4000ip`) reverse decompiler.
//!
//! Standard: Spirent AX/4000 Test Block (Wireshark epan/dissectors/packet-ax4000.c, IP 173 / UDP+TCP 3357).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `ax4000ip` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ax4000ip(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l3::ax4000ip::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Ax4000ip,
            tokens: String::from("ax4000ip"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
