//! Samba Cluster TDB Protocol (`ctdb`) reverse decompiler.
//!
//! Standard: Samba CTDB Cluster Messaging Protocol (TCP 4379).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `ctdb` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ctdb(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::ctdb::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Ctdb,
            tokens: String::from("ctdb"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
