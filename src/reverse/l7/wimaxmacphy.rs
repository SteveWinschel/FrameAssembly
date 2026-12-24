//! WiMAX MAC-PHY over Ethernet (NWGI) (`wimaxmacphy`) reverse decompiler.
//!
//! Standard: WiMAX Forum MAC-PHY Interface (Wireshark packet-wimaxmacphy.c).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `wimaxmacphy` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_wimaxmacphy(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::wimaxmacphy::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Wimaxmacphy,
            tokens: String::from("wimaxmacphy"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
