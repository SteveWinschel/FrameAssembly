//! Internet Reliable Transaction Protocol (IRTP) (`irtp`) reverse decompiler.
//!
//! Standard: RFC 938 (IANA 28).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::c_be_u16;
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect an `irtp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_irtp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 14 {
        return None;
    }
    let pkttype = *payload.first()?;
    let flags = *payload.get(1)?;
    let irtpport = c_be_u16(payload, 2)?;
    let seqnum = c_be_u16(payload, 4)?;
    let irtplen = c_be_u16(payload, 8)?;
    let checksum = c_be_u16(payload, 10)?;
    let mut tokens = String::from("irtp");
    push_if(&mut tokens, "pkttype", pkttype, 0);
    push_if(&mut tokens, "flags", flags, 0);
    push_if(&mut tokens, "irtpport", irtpport, 1);
    push_if(&mut tokens, "seqnum", seqnum, 1);
    push_if(&mut tokens, "irtplen", irtplen, 16);
    push_if(&mut tokens, "checksum", checksum, 0);
    Some(ProtocolDissection {
        protocol: Protocol::Irtp,
        tokens,
        residual_payload: payload.get(14..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
