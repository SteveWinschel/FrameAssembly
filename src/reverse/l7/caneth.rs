//! Controller Area Network over Ethernet (`caneth`) reverse decompiler.
//!
//! Standard: CANETH / ISO 11898 CAN-over-UDP Tunnel (UDP 11898).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `caneth` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_caneth(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::caneth::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Caneth,
            tokens: String::from("caneth"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
