//! IEEE 802.1Qbg Edge Control Protocol (ECP) (`ecp`) reverse decompiler.
//!
//! Standard: IEEE 802.1Qbg-2012.

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::c_be_u16;
use crate::reverse::push_if;
use alloc::string::String;

/// Attempts to dissect a `ecp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ecp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 8 {
        return None;
    }
    let b0 = *payload.first()?;
    let ver = (b0 >> 4) & 0x0F;
    let op = b0 & 0x0F;
    let subtype = c_be_u16(payload, 2)?;
    let seqnum = c_be_u16(payload, 4)?;
    let th = c_be_u16(payload, 6)?;
    let tlvtype = ((th >> 9) & 0x7F) as u8;
    let tlvlen = th & 0x01FF;
    let mut tokens = String::from("ecp");
    push_if(&mut tokens, "version", ver, 1);
    push_if(&mut tokens, "op", op, 0);
    push_if(&mut tokens, "subtype", subtype, 1);
    push_if(&mut tokens, "seqnum", seqnum, 1);
    push_if(&mut tokens, "tlvtype", tlvtype, 0);
    push_if(&mut tokens, "tlvlen", tlvlen, 0);
    let consumed = 46usize.min(payload.len());
    Some(ProtocolDissection {
        protocol: Protocol::Ecp,
        tokens,
        residual_payload: payload.get(consumed..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
