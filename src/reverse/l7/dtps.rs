//! DOF Tunnel Protocol Stack (`dtps`) reverse decompiler.
//!
//! Standard: OpenDOF Tunnel Protocol v0 (TCP 8567).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `dtps` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_dtps(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::dtps::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Dtps,
            tokens: String::from("dtps"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
