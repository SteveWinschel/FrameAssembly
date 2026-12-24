//! IEEE 1722.1 AVDECC Control Management (ACMP) (`avdeccacmp`) reverse decompiler.
//!
//! Standard: IEEE Std 1722.1-2021 (AVDECC over AVTP EtherType 0x22F0).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `avdeccacmp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_avdeccacmp(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::avdeccacmp::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Avdeccacmp,
            tokens: String::from("avdeccacmp"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
