//! IEEE 1722.1 AVDECC Control (AECP) (`avdeccaecp`) reverse decompiler.
//!
//! Standard: IEEE 1722.1-2013 §9.

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u64};
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `avdeccaecp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_avdeccaecp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 46 || *payload.first()? != 0xFB {
        return None;
    }
    let msgtype = *payload.get(1)? & 0x0F;
    let st_len = c_be_u16(payload, 2)?;
    if (st_len & 0x07FF) != 16 {
        return None;
    }
    let status = u8::try_from(st_len >> 11).ok()?;
    let targetid = c_be_u64(payload, 4)?;
    let ctrlid = c_be_u64(payload, 12)?;
    let seqid = c_be_u16(payload, 20)?;
    let cmdtype = c_be_u16(payload, 22)?;
    let mut tokens = String::from("avdeccaecp");
    push_if(&mut tokens, "msgtype", msgtype, 0);
    push_if(&mut tokens, "status", status, 0);
    push_if(&mut tokens, "targetid", targetid, 1);
    push_if(&mut tokens, "ctrlid", ctrlid, 2);
    push_if(&mut tokens, "seqid", seqid, 1);
    push_if(&mut tokens, "cmdtype", cmdtype, 0);
    Some(ProtocolDissection {
        protocol: Protocol::Avdeccaecp,
        tokens,
        residual_payload: payload.get(46..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
