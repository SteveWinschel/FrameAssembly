//! Fibre Channel over IP (IANA 133) (`fcipproto`) reverse decompiler.
//!
//! Standard: RFC 6172 / IANA 133 (pre-standard raw IP FC encapsulation).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::c_be_u16;
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect an `fcipproto` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_fcipproto(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 24 {
        return None;
    }
    let rctl = *payload.first()?;
    let did = (u32::from(*payload.get(1)?) << 16)
        | (u32::from(*payload.get(2)?) << 8)
        | u32::from(*payload.get(3)?);
    let csctl = *payload.get(4)?;
    let sid = (u32::from(*payload.get(5)?) << 16)
        | (u32::from(*payload.get(6)?) << 8)
        | u32::from(*payload.get(7)?);
    let fctype = *payload.get(8)?;
    let fctl = (u32::from(*payload.get(9)?) << 16)
        | (u32::from(*payload.get(10)?) << 8)
        | u32::from(*payload.get(11)?);
    let seqid = *payload.get(12)?;
    let seqcnt = c_be_u16(payload, 14)?;
    let oxid = c_be_u16(payload, 16)?;
    let rxid = c_be_u16(payload, 18)?;
    let mut tokens = String::from("fcipproto");
    push_if(&mut tokens, "rctl", rctl, 6);
    push_if(&mut tokens, "did", did, 1);
    push_if(&mut tokens, "csctl", csctl, 0);
    push_if(&mut tokens, "sid", sid, 2);
    push_if(&mut tokens, "fctype", fctype, 8);
    push_if(&mut tokens, "fctl", fctl, 0x29_0000);
    push_if(&mut tokens, "seqid", seqid, 0);
    push_if(&mut tokens, "seqcnt", seqcnt, 0);
    push_if(&mut tokens, "oxid", oxid, 1);
    push_if(&mut tokens, "rxid", rxid, 0xFFFF);
    Some(ProtocolDissection {
        protocol: Protocol::Fcipproto,
        tokens,
        residual_payload: payload.get(24..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
