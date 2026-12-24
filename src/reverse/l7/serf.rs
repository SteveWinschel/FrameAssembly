//! HashiCorp Serf / Consul SWIM Gossip (`serf`) reverse decompiler.
//!
//! Standard: HashiCorp Serf / Memberlist Wire Spec (<https://github.com/hashicorp/memberlist/blob/master/net.go>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `serf` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_serf(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::serf::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Serf,
            tokens: String::from("serf"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
