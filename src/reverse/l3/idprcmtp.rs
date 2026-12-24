//! IDPR Control Message Transport Protocol (`idprcmtp`) reverse decompiler.
//!
//! Standard: RFC 1479 (IANA 38).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32};
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect an `idprcmtp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_idprcmtp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 12 {
        return None;
    }
    let version = *payload.first()?;
    let mtype = *payload.get(1)?;
    let msglen = c_be_u16(payload, 2)?;
    let seqnum = c_be_u32(payload, 4)?;
    let acknum32 = c_be_u32(payload, 8)?;
    let mut tokens = String::from("idprcmtp");
    push_if(&mut tokens, "version", version, 1);
    push_if(&mut tokens, "mtype", mtype, 0);
    push_if(&mut tokens, "msglen", msglen, 12);
    push_if(&mut tokens, "seqnum", seqnum, 1);
    push_if(&mut tokens, "acknum32", acknum32, 0);
    Some(ProtocolDissection {
        protocol: Protocol::Idprcmtp,
        tokens,
        residual_payload: payload.get(12..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
