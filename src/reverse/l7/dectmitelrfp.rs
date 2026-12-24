//! Mitel/Aastra DECT RFP Control (`dectmitelrfp`) reverse decompiler.
//!
//! Standard: Mitel/Aastra RFP/OMM Protocol.

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bytes_if, push_flag_if};
use crate::reverse::{ProtocolDissection, push_if};
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

/// Attempts to dissect a `dectmitelrfp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_dectmitelrfp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 26 {
        return None;
    }
    let msgtype = c_be_u16(payload, 0)?;
    let msglen = c_be_u16(payload, 2)?;
    let version = c_be_u16(payload, 4)?;
    let callid = c_be_u16(payload, 6)?;
    let rejectreason = c_be_u32(payload, 8)?;
    let rfpid = c_be_u32(payload, 12)?;

    let mut tokens = String::from("dectmitelrfp");
    match msgtype {
        2 => {}
        1 => push_flag_if(&mut tokens, "ctrlack", true),
        3 => push_flag_if(&mut tokens, "heartbeat", true),
        other => push_if(&mut tokens, "msgtype", other, 2),
    }
    push_if(&mut tokens, "msglen", msglen, 2);
    push_if(&mut tokens, "version", version, 0);
    push_if(&mut tokens, "callid", callid, 0);
    push_if(&mut tokens, "rejectreason", rejectreason, 0);
    if rfpid != 0 {
        let _ = write!(tokens, " rfpid {rfpid}");
    }
    push_bytes_if(&mut tokens, "body", payload.get(26..)?, &[]);
    Some(ProtocolDissection {
        protocol: Protocol::Dectmitelrfp,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
