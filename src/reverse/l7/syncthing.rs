//! Syncthing Block Exchange Protocol (BEP v1) (`syncthing`) reverse decompiler.
//!
//! Standard: Syncthing BEP v1 Spec (<https://docs.syncthing.net/specs/bep-v1.html>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `syncthing` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_syncthing(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::syncthing::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Syncthing,
            tokens: String::from("syncthing"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
