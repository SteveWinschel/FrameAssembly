//! Network Status (NETSTAT) (`netstat`) reverse decompiler.
//!
//! Standard: RFC 866 / IANA Service Port 15 (<https://www.iana.org/assignments/service-names-port-numbers/>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `netstat` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_netstat(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::netstat::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Netstat,
            tokens: String::from("netstat"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
