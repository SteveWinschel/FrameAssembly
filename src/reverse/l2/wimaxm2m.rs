//! WiMAX MAC-to-MAC (M2M) Ethernet (0x08F0) (`wimaxm2m`) reverse decompiler.
//!
//! Standard: IEEE 802.16 WiMAX M2M (EtherType 0x08F0).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `wimaxm2m` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_wimaxm2m(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::wimaxm2m::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Wimaxm2m,
            tokens: String::from("wimaxm2m"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
