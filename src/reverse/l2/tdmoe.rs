//! Digium TDMoE Protocol (0xD00D) (`tdmoe`) reverse decompiler.
//!
//! Standard: Digium/Asterisk DAHDI TDMoE (EtherType 0xD00D).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `tdmoe` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_tdmoe(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::tdmoe::DEFAULT_BODY;
    let body = payload.get(..def.len())?;
    if body.get(5..) != def.get(5..) {
        return None;
    }
    let subaddr = u16::from_be_bytes(body.get(0..2)?.try_into().ok()?);
    let samples = *body.get(2)?;
    let flags = *body.get(3)?;
    let channels = *body.get(4)?;

    let mut tokens = String::from("tdmoe");
    push_if(&mut tokens, "subaddr", subaddr, 0);
    push_if(&mut tokens, "samples", samples, 0);
    push_if(&mut tokens, "flags", flags, 0);
    push_if(&mut tokens, "channels", channels, 0);
    Some(ProtocolDissection {
        protocol: Protocol::Tdmoe,
        tokens,
        residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
