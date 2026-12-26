//! SSCOPMCE (ITU-T Q.2111) (`sscopmce`) reverse decompiler.
//!
//! Standard: ITU-T Q.2111 (IANA 128).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `sscopmce` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_sscopmce(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l3::sscopmce::DEFAULT_BODY;
    let body = payload.get(..def.len())?;
    let padlen = *body.first()?;
    let pdutype = *body.get(1)?;
    if padlen > 3 || pdutype > 15 || body.get(2..5) != def.get(2..5) {
        return None;
    }
    let sendseq = (u32::from(*body.get(5)?) << 16)
        | (u32::from(*body.get(6)?) << 8)
        | u32::from(*body.get(7)?);

    let mut tokens = String::from("sscopmce");
    push_if(&mut tokens, "pdutype", pdutype, 8);
    push_if(&mut tokens, "padlen", padlen, 0);
    push_if(&mut tokens, "sendseq", sendseq, 0);
    Some(ProtocolDissection {
        protocol: Protocol::Sscopmce,
        tokens,
        residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
