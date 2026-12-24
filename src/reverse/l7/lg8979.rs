//! Landis & Gyr Telegyr 8979 (`lg8979`) reverse decompiler.
//!
//! Standard: Landis & Gyr Telegyr 8979 SCADA RTU Protocol (over TCP).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `lg8979` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_lg8979(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::lg8979::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Lg8979,
            tokens: String::from("lg8979"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
