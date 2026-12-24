//! Ettus USRP Hardware Driver (UHD Control) (`uhd`) reverse decompiler.
//!
//! Standard: Ettus Research USRP UHD UDP Control Protocol (UDP 49152/49153).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `uhd` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_uhd(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::uhd::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Uhd,
            tokens: String::from("uhd"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
