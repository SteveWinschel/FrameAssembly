//! Telkonet Powerline Protocol (0x88A1) (`telkonet`) reverse decompiler.
//!
//! Standard: Telkonet Powerline Communications (EtherType 0x88A1).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `telkonet` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_telkonet(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::telkonet::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Telkonet,
            tokens: String::from("telkonet"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
