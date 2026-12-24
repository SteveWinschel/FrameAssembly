//! MQTT for Sensor Networks (MQTT-SN) (`mqttsn`) reverse decompiler.
//!
//! Standard: OASIS / IBM MQTT-SN Protocol Specification v1.2.

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `mqttsn` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_mqttsn(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::mqttsn::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Mqttsn,
            tokens: String::from("mqttsn"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
