//! Xerox XNS Sequenced Packet Protocol (SPP) (`xnsspp`) reverse decompiler.
//!
//! Standard: Xerox Network Systems SPP (EtherType 0x0600, IDP Packet Type 5).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `xnsspp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_xnsspp(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::xnsspp::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Xnsspp,
            tokens: String::from("xnsspp"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
