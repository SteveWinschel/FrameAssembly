//! Apache ZooKeeper Jute Protocol (`zookeeper`) reverse decompiler.
//!
//! Standard: Apache ZooKeeper Jute Spec (<https://zookeeper.apache.org/doc/current/zookeeperInternals.html>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `zookeeper` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_zookeeper(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::zookeeper::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Zookeeper,
            tokens: String::from("zookeeper"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
