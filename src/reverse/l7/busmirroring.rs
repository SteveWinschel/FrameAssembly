//! AUTOSAR Bus Mirroring Protocol (`busmirroring`) reverse decompiler.
//!
//! Standard: AUTOSAR R20-11 Specification of Bus Mirroring (UDP 30511).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `busmirroring` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_busmirroring(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::busmirroring::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Busmirroring,
            tokens: String::from("busmirroring"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
