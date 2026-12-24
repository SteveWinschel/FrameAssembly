//! AFS/Rx RPC Protocol (`rx`) reverse decompiler.
//!
//! Standard: Transarc/OpenAFS Rx RPC Specification (IANA UDP 7000-7009, 7021).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32};
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect an `rx` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_rx(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 28 {
        return None;
    }
    let epoch = c_be_u32(payload, 0)?;
    let cid = c_be_u32(payload, 4)?;
    let callnum = c_be_u32(payload, 8)?;
    let rxseq = c_be_u32(payload, 12)?;
    let serial = c_be_u32(payload, 16)?;
    let rxtype = *payload.get(20)?;
    let rxflags = *payload.get(21)?;
    let userstatus = *payload.get(22)?;
    let secindex = *payload.get(23)?;
    let serviceid = c_be_u16(payload, 26)?;
    if !(1..=13).contains(&rxtype) || (rxtype == 1 && serviceid != 0) {
        return None;
    }

    let mut tokens = String::from("rx");
    push_if(&mut tokens, "epoch", epoch, 1);
    push_if(&mut tokens, "cid", cid, 4);
    push_if(&mut tokens, "callnum", callnum, 1);
    push_if(&mut tokens, "rxseq", rxseq, 0);
    push_if(&mut tokens, "serial", serial, 1);
    push_if(&mut tokens, "rxtype", rxtype, 4);
    push_if(&mut tokens, "rxflags", rxflags, 0);
    push_if(&mut tokens, "userstatus", userstatus, 0);
    push_if(&mut tokens, "secindex", secindex, 0);
    push_if(&mut tokens, "serviceid", serviceid, 0);

    let consumed = if rxtype == 4 && payload.len() >= 46 {
        let bufspace = c_be_u16(payload, 28)?;
        let reason = *payload.get(44)?;
        push_if(&mut tokens, "bufspace", bufspace, 10);
        push_if(&mut tokens, "reason", reason, 1);
        46usize
    } else if rxtype == 6 && payload.len() >= 32 {
        let abortcode = c_be_u32(payload, 28)?;
        push_if(&mut tokens, "abortcode", abortcode, 0);
        32usize
    } else {
        28usize
    };

    Some(ProtocolDissection {
        protocol: Protocol::Rx,
        tokens,
        residual_payload: payload.get(consumed..)?.to_vec(),
        explicit_transport: None,
    })
}
