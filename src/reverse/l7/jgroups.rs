//! JGroups Cluster Messaging Protocol (`jgroups`) reverse decompiler.
//!
//! Standard: JGroups Wire Format Spec (<http://www.jgroups.org/manual5/index.html>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `jgroups` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_jgroups(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::jgroups::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Jgroups,
            tokens: String::from("jgroups"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
