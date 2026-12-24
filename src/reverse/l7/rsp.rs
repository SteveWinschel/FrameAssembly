//! RMCP Security-Extensions Protocol (RSP) (`rsp`) reverse decompiler.
//!
//! Standard: DMTF Alert Standard Format (ASF) 2.0 RSP (UDP 664, Wireshark packet-rmcp.c).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `rsp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_rsp(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::rsp::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Rsp,
            tokens: String::from("rsp"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
