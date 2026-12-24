//! IEEE 802.21 Media Independent Handover (MIH) (`mih`) reverse decompiler.
//!
//! Standard: IEEE Std 802.21-2008.

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::{c_be_u16, push_bool_if};
use crate::reverse::push_if;
use alloc::string::String;

/// Attempts to dissect a `mih` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_mih(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 8 {
        return None;
    }
    let b0 = *payload.first()?;
    let ver = (b0 >> 4) & 0x0F;
    let ackreq = (b0 & 0x08) != 0;
    let ackrsp = (b0 & 0x04) != 0;
    let uir = (b0 & 0x02) != 0;
    let mflag = (b0 & 0x01) != 0;
    let fn_num = (*payload.get(1)? >> 1) & 0x7F;
    let mid = c_be_u16(payload, 2)?;
    let sid = ((mid >> 12) & 0x0F) as u8;
    let opcode = ((mid >> 10) & 0x03) as u8;
    let aid = mid & 0x03FF;
    let tid = c_be_u16(payload, 4)? & 0x0FFF;
    let paylen = c_be_u16(payload, 6)?;
    let tlvtype = if paylen >= 2 {
        payload.get(8).copied().unwrap_or(0)
    } else {
        0
    };
    let consumed = 8usize.checked_add(usize::from(paylen))?.min(payload.len());
    let mut tokens = String::from("mih");
    push_if(&mut tokens, "version", ver, 1);
    push_bool_if(&mut tokens, "ackreq", ackreq, false);
    push_bool_if(&mut tokens, "ackrsp", ackrsp, false);
    push_bool_if(&mut tokens, "uir", uir, false);
    push_bool_if(&mut tokens, "mflag", mflag, false);
    push_if(&mut tokens, "fn", fn_num, 0);
    push_if(&mut tokens, "sid", sid, 1);
    push_if(&mut tokens, "opcode", opcode, 1);
    push_if(&mut tokens, "aid", aid, 1);
    push_if(&mut tokens, "tid", tid, 1);
    push_if(
        &mut tokens,
        "paylen",
        paylen,
        if tlvtype != 0 { 2 } else { 0 },
    );
    push_if(&mut tokens, "tlvtype", tlvtype, 0);
    Some(ProtocolDissection {
        protocol: Protocol::Mih,
        tokens,
        residual_payload: payload.get(consumed..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
