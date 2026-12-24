//! Ceph Messenger v1 Protocol (`ceph`) reverse decompiler.
//!
//! Standard: Ceph msgr1 Monitor/OSD Wire Protocol (TCP 6789/6800+).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `ceph` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ceph(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::ceph::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Ceph,
            tokens: String::from("ceph"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
