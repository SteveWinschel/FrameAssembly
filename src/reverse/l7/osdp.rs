//! Open Supervised Device Protocol (SIA OSDP v2.2) (`osdp`) reverse decompiler.
//!
//! Standard: SIA OSDP v2.2 / IEC 60839-11-5 (<https://www.securityindustry.org/industry-standards/osdp/>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `osdp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_osdp(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::osdp::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Osdp,
            tokens: String::from("osdp"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
