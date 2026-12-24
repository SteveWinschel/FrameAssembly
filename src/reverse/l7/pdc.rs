//! PDC (Private Data Channel / IEEE C37.118 Predecessor) (`pdc`) reverse decompiler.
//!
//! Standard: BPA PDCstream Protocol (Wireshark packet-pdc.c).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `pdc` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_pdc(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::pdc::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Pdc,
            tokens: String::from("pdc"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
