//! ScyllaDB Internal Seastar RPC (`scylla`) reverse decompiler.
//!
//! Standard: ScyllaDB Seastar RPC Wire Format (Wireshark packet-scylla.c).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `scylla` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_scylla(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::scylla::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Scylla,
            tokens: String::from("scylla"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
