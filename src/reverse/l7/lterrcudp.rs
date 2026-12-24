//! 3GPP LTE RRC over UDP (`lterrcudp`) reverse decompiler.
//!
//! Standard: 3GPP TS 36.331 (E-UTRA RRC Unaligned PER over UDP).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `lterrcudp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_lterrcudp(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::lterrcudp::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Lterrcudp,
            tokens: String::from("lterrcudp"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
