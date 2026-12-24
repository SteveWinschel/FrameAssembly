//! Stratum v1 Mining JSON-RPC (`stratumv1`) reverse decompiler.
//!
//! Standard: Stratum v1 Protocol Spec (<https://en.bitcoin.it/wiki/Stratum_mining_protocol>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `stratumv1` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_stratumv1(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::stratumv1::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Stratumv1,
            tokens: String::from("stratumv1"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
