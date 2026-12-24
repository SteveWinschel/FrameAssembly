//! Bit Index Explicit Replication (BIER, RFC 8296) (`bier`) reverse decompiler.
//!
//! Standard: RFC 8296 (EtherType 0xAB37 non-MPLS / MPLS BIFT).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `bier` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_bier(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::bier::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Bier,
            tokens: String::from("bier"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
