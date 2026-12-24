//! Microsoft Proxy Protocol (`msproxy`) reverse decompiler.
//!
//! Standard: Microsoft WinSock Proxy Control Protocol (UDP 1745).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `msproxy` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_msproxy(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::msproxy::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Msproxy,
            tokens: String::from("msproxy"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
