//! Corosync Totemnet Cluster Transport (`corosync`) reverse decompiler.
//!
//! Standard: Corosync Totemnet Security Header Protocol (UDP 5404-5405).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `corosync` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_corosync(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::corosync::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Corosync,
            tokens: String::from("corosync"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
