//! Open Charge Point Interface (OCPI 2.2.1) (`ocpi`) reverse decompiler.
//!
//! Standard: EVRoaming Foundation OCPI 2.2.1 (<https://github.com/ocpi/ocpi/tree/release-2.2.1-bugfixes>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `ocpi` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ocpi(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::ocpi::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Ocpi,
            tokens: String::from("ocpi"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
