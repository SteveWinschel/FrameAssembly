//! Intel Omni-Path Fabric Executive Header (`opafe`) reverse decompiler.
//!
//! Standard: Intel Omni-Path Architecture Fabric Executive (TCP 3245-3248).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, c_be_u64, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect an `opafe` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_opafe(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 128 {
        return None;
    }
    let hdrver = c_be_u32(payload, 0)?;
    let msglen = usize::try_from(c_be_u32(payload, 4)?).ok()?;
    if msglen < 128 || msglen > payload.len() {
        return None;
    }
    let frame = payload.get(..msglen)?;
    let oobmagic = c_be_u32(frame, 8)?;
    let basever = *frame.get(24)?;
    let mgmtclass = *frame.get(25)?;
    let classver = *frame.get(26)?;
    let method = *frame.get(27)?;
    let status = c_be_u16(frame, 28)?;
    let tid = c_be_u64(frame, 32)?;
    let attrid = c_be_u16(frame, 40)?;
    let attrmod = c_be_u32(frame, 44)?;
    let madhex = frame.get(128..)?;

    let mut tokens = String::from("opafe");
    push_if(&mut tokens, "hdrver", hdrver, 65536);
    push_if(&mut tokens, "oobmagic", oobmagic, 0);
    push_if(&mut tokens, "basever", basever, 0);
    push_if(&mut tokens, "mgmtclass", mgmtclass, 0);
    push_if(&mut tokens, "classver", classver, 0);
    push_if(&mut tokens, "method", method, 0);
    push_if(&mut tokens, "status", status, 0);
    push_if(&mut tokens, "attrid", attrid, 0);
    push_if(&mut tokens, "attrmod", attrmod, 0);
    push_if(&mut tokens, "tid", tid, 0);
    if !madhex.is_empty() && madhex.iter().all(|&b| b == 0) {
        push_if(&mut tokens, "msglen", msglen as u32, 128);
    } else {
        push_bytes_if(&mut tokens, "madhex", madhex, &[]);
    }

    Some(ProtocolDissection {
        protocol: Protocol::Opafe,
        tokens,
        residual_payload: payload.get(msglen..)?.to_vec(),
        explicit_transport: None,
    })
}
