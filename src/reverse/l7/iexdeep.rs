//! IEX-TP Market Data Transport Protocol (`iexdeep`) reverse decompiler.
//!
//! Standard: IEX-TP v1.0 Spec (<https://iextrading.com/docs/IEX%20Transport%20Specification.pdf>).

use alloc::string::String;
use core::fmt::Write as _;

use crate::ast::Protocol;
use crate::builders::l7::iexdeep::DEFAULT_SENDTIME;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::{c_le_u16, c_le_u32, c_le_u64, push_bytes_if};

/// Attempts to dissect an `iexdeep` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_iexdeep(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 40 || *payload.first()? != 1 || *payload.get(1)? != 0 {
        return None;
    }
    let protocolid = c_le_u16(payload, 2)?;
    if protocolid != 0x8003 && protocolid != 0x8004 {
        return None;
    }
    let channelid = c_le_u32(payload, 4)?;
    let sessionid = c_le_u32(payload, 8)?;
    let paylen = usize::from(c_le_u16(payload, 12)?);
    let end = 40usize.checked_add(paylen)?;
    if end > payload.len() {
        return None;
    }
    let msgcount = c_le_u16(payload, 14)?;
    let streamoffset = c_le_u64(payload, 16)?;
    let firstseq = c_le_u64(payload, 24)?;
    let sendtime = c_le_u64(payload, 32)?;

    let mut out = String::from("iexdeep");
    if protocolid != 0x8003 {
        let _ = write!(out, " protocolid 0x{protocolid:04x}");
    }
    if channelid != 1 {
        let _ = write!(out, " channelid {channelid}");
    }
    if sessionid != 1 {
        let _ = write!(out, " sessionid {sessionid}");
    }
    if msgcount != 0 {
        let _ = write!(out, " msgcount {msgcount}");
    }
    if streamoffset != 0 {
        let _ = write!(out, " streamoffset {streamoffset}");
    }
    if firstseq != 0 {
        let _ = write!(out, " firstseq {firstseq}");
    }
    if sendtime != DEFAULT_SENDTIME {
        let _ = write!(out, " sendtime {sendtime}");
    }
    push_bytes_if(&mut out, "body", payload.get(40..end)?, &[]);

    Some(ProtocolDissection {
        protocol: Protocol::Iexdeep,
        tokens: out,
        residual_payload: payload.get(end..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
