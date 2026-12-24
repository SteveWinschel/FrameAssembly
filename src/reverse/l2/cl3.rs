//! CableLabs Layer-3 Protocol (CL3, 0xB4E3) (`cl3`) reverse decompiler.
//!
//! Standard: CableLabs Dual-Channel Wi-Fi CL3 (EtherType 0xB4E3).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `cl3` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_cl3(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::cl3::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Cl3,
            tokens: String::from("cl3"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
