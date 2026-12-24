//! IEC 60870-5-103 (`iec103`) reverse decompiler.
//!
//! Standard: IEC 60870-5-103 Protection Equipment Companion Standard (FT1.2 over TCP).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `iec103` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_iec103(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::iec103::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Iec103,
            tokens: String::from("iec103"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
