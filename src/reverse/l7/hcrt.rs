//! Hotline Command-Response Transaction (`hcrt`) reverse decompiler.
//!
//! Standard: Wireshark HCrt Dissector Spec (UDP 47000 / EtherType 0xF052).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `hcrt` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_hcrt(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::hcrt::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Hcrt,
            tokens: String::from("hcrt"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
