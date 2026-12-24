//! Neighborhood Watch Protocol (`nwp`) reverse decompiler.
//!
//! Standard: Neighborhood Watch Protocol (EtherType 0xC0DF, Wireshark packet-nwp.c).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `nwp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_nwp(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::nwp::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Nwp,
            tokens: String::from("nwp"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
