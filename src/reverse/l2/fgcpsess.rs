//! Fortinet FGCP Cluster Session Sync (`fgcpsess`) reverse decompiler.
//!
//! Standard: Fortinet FortiGate Cluster Protocol Session Sync (EtherType 0x8893).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `fgcpsess` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_fgcpsess(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::fgcpsess::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Fgcpsess,
            tokens: String::from("fgcpsess"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
