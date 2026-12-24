//! Bachmann bluecom Real-Time Ethernet (`bluecom`) reverse decompiler.
//!
//! Standard: Bachmann bluecom Real-Time Ethernet (EtherType 0x892D).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `bluecom` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_bluecom(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::bluecom::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Bluecom,
            tokens: String::from("bluecom"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
