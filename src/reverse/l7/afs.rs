//! Andrew File System (AFS over Rx) (`afs`) reverse decompiler.
//!
//! Standard: OpenAFS / Transarc AFS-3 RPC Specification (UDP 7000-7009, 7021).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect an `afs` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_afs(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 40 {
        return None;
    }
    let rxtype = *payload.get(20)?;
    let serviceid = c_be_u16(payload, 26)?;
    if rxtype != 1 || serviceid == 0 {
        return None;
    }
    let epoch = c_be_u32(payload, 0)?;
    let cid = c_be_u32(payload, 4)?;
    let callnum = c_be_u32(payload, 8)?;
    let rxseq = c_be_u32(payload, 12)?;
    let serial = c_be_u32(payload, 16)?;
    let rxflags = *payload.get(21)?;
    let secindex = *payload.get(23)?;
    let opcode = c_be_u32(payload, 28)?;
    let volid = c_be_u32(payload, 32)?;
    let voltype = c_be_u32(payload, 36)?;
    let argshex = payload.get(40..)?;

    let mut tokens = String::from("afs");
    push_if(&mut tokens, "opcode", opcode, 503);
    push_if(&mut tokens, "serviceid", serviceid, 52);
    push_if(&mut tokens, "volid", volid, 536_870_912);
    push_if(&mut tokens, "voltype", voltype, 0);
    push_if(&mut tokens, "epoch", epoch, 1_694_498_817);
    push_if(&mut tokens, "cid", cid, 4);
    push_if(&mut tokens, "callnum", callnum, 1);
    push_if(&mut tokens, "rxseq", rxseq, 1);
    push_if(&mut tokens, "serial", serial, 1);
    push_if(&mut tokens, "rxflags", rxflags, 5);
    push_if(&mut tokens, "secindex", secindex, 0);
    push_bytes_if(&mut tokens, "argshex", argshex, &[]);

    Some(ProtocolDissection {
        protocol: Protocol::Afs,
        tokens,
        residual_payload: alloc::vec::Vec::new(),
        explicit_transport: None,
    })
}
