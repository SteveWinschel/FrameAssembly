//! Banyan VINES Echo (0x0BAF) (`vinesecho`) reverse decompiler.
//!
//! Standard: Banyan VINES Echo (EtherType 0x0BAF).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, bytes_to_hex_lower};

/// Attempts to dissect a `vinesecho` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_vinesecho(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::vinesecho::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Vinesecho,
            tokens: String::from("vinesecho"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    let mut tokens = String::from("vinesecho");
    let _ = write!(tokens, " echodata \"{}\"", bytes_to_hex_lower(payload));
    Some(ProtocolDissection {
        protocol: Protocol::Vinesecho,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
