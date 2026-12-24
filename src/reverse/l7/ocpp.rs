//! Open Charge Point Protocol (OCPP 1.6J/2.0.1) (`ocpp`) reverse decompiler.
//!
//! Standard: Open Charge Alliance OCPP 1.6J / 2.0.1 (<https://openchargealliance.org/protocols/open-charge-point-protocol/>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `ocpp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ocpp(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::ocpp::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Ocpp,
            tokens: String::from("ocpp"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
