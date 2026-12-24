//! HAProxy PROXY Protocol (v1/v2) (`proxy`) reverse decompiler.
//!
//! Standard: HAProxy PROXY Protocol Specification v1 & v2 (haproxy.org/download/2.8/doc/proxy-protocol.txt).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `proxy` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_proxy(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::proxy::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Proxy,
            tokens: String::from("proxy"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
