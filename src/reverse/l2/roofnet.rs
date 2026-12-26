//! MIT Roofnet Mesh Protocol (0x0641..0x0645) (`roofnet`) reverse decompiler.
//!
//! Standard: MIT Roofnet (EtherType 0x0641).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `roofnet` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_roofnet(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::roofnet::DEFAULT_BODY;
    let body = payload.get(..def.len())?;
    if body.get(4..10) != def.get(4..10) || body.get(12..) != def.get(12..) {
        return None;
    }
    let version = *body.first()?;
    let rtype = *body.get(1)?;
    let nlinks = *body.get(2)?;
    let nextent = *body.get(3)?;
    let rlen = u16::from_be_bytes(body.get(10..12)?.try_into().ok()?);

    let mut tokens = String::from("roofnet");
    push_if(&mut tokens, "version", version, 1);
    push_if(&mut tokens, "rtype", rtype, 1);
    push_if(&mut tokens, "nlinks", nlinks, 0);
    push_if(&mut tokens, "nextent", nextent, 0);
    push_if(&mut tokens, "rlen", rlen, 0x0018);
    Some(ProtocolDissection {
        protocol: Protocol::Roofnet,
        tokens,
        residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
