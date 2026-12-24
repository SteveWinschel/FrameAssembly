//! Open Policy Service Interface (OPSI) (`opsi`) reverse decompiler.
//!
//! Standard: OPSI RADIUS-like telecom policy control spec (Wireshark packet-opsi.c).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `opsi` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_opsi(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::opsi::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Opsi,
            tokens: String::from("opsi"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
