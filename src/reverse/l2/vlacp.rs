//! Avaya/Nortel Virtual LACP (0x8103) (`vlacp`) reverse decompiler.
//!
//! Standard: Avaya/Nortel VLACP (EtherType 0x8103).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `vlacp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_vlacp(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::vlacp::DEFAULT_BODY;
    let body = payload.get(..def.len())?;
    if body.get(4..) != def.get(4..) {
        return None;
    }
    let subtype = *body.first()?;
    let ver = *body.get(1)?;
    let holdtime = u16::from_be_bytes(body.get(2..4)?.try_into().ok()?);

    let mut tokens = String::from("vlacp");
    push_if(&mut tokens, "subtype", subtype, 0x01);
    push_if(&mut tokens, "ver", ver, 0x01);
    push_if(&mut tokens, "holdtime", holdtime, 0x1400);
    Some(ProtocolDissection {
        protocol: Protocol::Vlacp,
        tokens,
        residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
