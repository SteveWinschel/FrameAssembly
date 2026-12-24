//! 3GPP MBMS Synchronisation Protocol (SYNC) (`mbmssync`) reverse decompiler.
//!
//! Standard: 3GPP TS 25.446 (MBMS Synchronisation Protocol, SYNC).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `mbmssync` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_mbmssync(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::mbmssync::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Mbmssync,
            tokens: String::from("mbmssync"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
