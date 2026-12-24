//! Laplink (`laplink`) reverse decompiler.
//!
//! Standard: Laplink Gold/PCsync Wire Protocol (IANA TCP/UDP 1547).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `laplink` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_laplink(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::laplink::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Laplink,
            tokens: String::from("laplink"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
