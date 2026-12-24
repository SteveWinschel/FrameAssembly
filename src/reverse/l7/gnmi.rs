//! gNMI (gRPC Network Management Interface) (`gnmi`) reverse decompiler.
//!
//! Standard: OpenConfig gNMI Spec v0.10 (<https://github.com/openconfig/reference/blob/master/rpc/gnmi/gnmi-specification.md>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `gnmi` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_gnmi(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::gnmi::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Gnmi,
            tokens: String::from("gnmi"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
