//! Avaya/Nortel Virtual LACP (0x8103) (`vlacp`) reverse decompiler.
//!
//! Standard: Avaya/Nortel VLACP (EtherType 0x8103).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `vlacp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_vlacp(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::vlacp::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Vlacp,
            tokens: String::from("vlacp"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
