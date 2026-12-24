//! RoCEv1 / InfiniBand over Ethernet (0x8915) (`roce`) reverse decompiler.
//!
//! Standard: IBTA Annex A16 RoCEv1 (EtherType 0x8915).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `roce` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_roce(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::roce::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Roce,
            tokens: String::from("roce"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
