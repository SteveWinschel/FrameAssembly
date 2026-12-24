//! DVB SimulCrypt (ETSI TS 103 197) (`simulcrypt`) reverse decompiler.
//!
//! Standard: ETSI TS 103 197 (DVB SimulCrypt Head-End Architecture & Synchronisation).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `simulcrypt` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_simulcrypt(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::simulcrypt::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Simulcrypt,
            tokens: String::from("simulcrypt"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
