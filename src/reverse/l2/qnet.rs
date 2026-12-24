//! QNX6 QNET LWL4 Protocol (0x8204) (`qnet`) reverse decompiler.
//!
//! Standard: QNX Neutrino QNET Ethernet LWL4 (EtherType 0x8204).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `qnet` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_qnet(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::qnet::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Qnet,
            tokens: String::from("qnet"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
