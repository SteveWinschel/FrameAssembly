//! ENEA LINX Inter-Process Communication (0x8911) (`linx`) reverse decompiler.
//!
//! Standard: ENEA LINX Ethernet CM (EtherType 0x8911).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `linx` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_linx(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::linx::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Linx,
            tokens: String::from("linx"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
