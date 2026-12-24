//! Inter-Domain Policy Routing Protocol (IDPR) (`idpr`) reverse decompiler.
//!
//! Standard: RFC 1479 (IANA 35).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32};
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect an `idpr` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_idpr(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 8 {
        return None;
    }
    let version = *payload.first()?;
    let mtype = *payload.get(1)?;
    let msglen = c_be_u16(payload, 2)?;
    let pathid = c_be_u32(payload, 4)?;
    let mut tokens = String::from("idpr");
    push_if(&mut tokens, "version", version, 1);
    push_if(&mut tokens, "mtype", mtype, 0);
    push_if(&mut tokens, "msglen", msglen, 8);
    push_if(&mut tokens, "pathid", pathid, 1);
    Some(ProtocolDissection {
        protocol: Protocol::Idpr,
        tokens,
        residual_payload: payload.get(8..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
