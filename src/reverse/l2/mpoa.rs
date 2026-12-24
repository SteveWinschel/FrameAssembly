//! ATM MPOA over Ethernet (0x884C) (`mpoa`) reverse decompiler.
//!
//! Standard: ATM Forum AF-MPOA-0087 (EtherType 0x884C).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `mpoa` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_mpoa(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::mpoa::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Mpoa,
            tokens: String::from("mpoa"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
