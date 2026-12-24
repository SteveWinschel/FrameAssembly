//! Reliable Data Protocol (RFC 908/1151 RDP) (`rfc908rdp`) reverse decompiler.
//!
//! Standard: RFC 908 / RFC 1151 (IANA 27).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `rfc908rdp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_rfc908rdp(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l3::rfc908rdp::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Rfc908rdp,
            tokens: String::from("rfc908rdp"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
