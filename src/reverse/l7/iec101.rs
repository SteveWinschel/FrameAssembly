//! IEC 60870-5-101 (`iec101`) reverse decompiler.
//!
//! Standard: IEC 60870-5-101 Telecontrol Protocol (FT1.2 over TCP).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `iec101` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_iec101(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::iec101::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Iec101,
            tokens: String::from("iec101"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
