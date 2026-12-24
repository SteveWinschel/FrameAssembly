//! Media Agnostic USB (MA-USB) (`mausb`) reverse decompiler.
//!
//! Standard: USB-IF Media Agnostic USB (MA-USB) Specification v1.0.

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `mausb` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_mausb(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::mausb::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Mausb,
            tokens: String::from("mausb"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
