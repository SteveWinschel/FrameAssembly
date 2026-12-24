//! Raw Frame Relay over Ethernet (0x6559) (`rawfr`) reverse decompiler.
//!
//! Standard: RFC 1701 / ITU-T Q.922 (EtherType 0x6559).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `rawfr` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_rawfr(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::rawfr::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Rawfr,
            tokens: String::from("rawfr"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
