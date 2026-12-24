//! Linux Distributed Lock Manager v3 (`dlm3`) reverse decompiler.
//!
//! Standard: Linux Kernel DLM v3 (TCP/SCTP 21064).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_le_u16, c_le_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect a `dlm3` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_dlm3(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 16 {
        return None;
    }
    let minorver = c_le_u16(payload, 0)?;
    let majorver = c_le_u16(payload, 2)?;
    let h_length = usize::from(c_le_u16(payload, 12)?);
    if majorver != 3 || h_length < 16 || h_length > payload.len() {
        return None;
    }
    let lockspace = c_le_u32(payload, 4)?;
    let nodeid = c_le_u32(payload, 8)?;
    let cmd = *payload.get(14)?;
    let pad = *payload.get(15)?;

    let mut tokens = String::from("dlm3");
    push_if(&mut tokens, "majorver", majorver, 3);
    push_if(&mut tokens, "minorver", minorver, 0);
    push_if(&mut tokens, "lockspace", lockspace, 1);
    push_if(&mut tokens, "nodeid", nodeid, 1);
    push_if(&mut tokens, "cmd", cmd, 1);
    push_if(&mut tokens, "pad", pad, 0);

    if h_length >= 36 {
        let msgtype = c_le_u32(payload, 16)?;
        let dstnodeid = c_le_u32(payload, 20)?;
        let pid = c_le_u32(payload, 24)?;
        let lkid = c_le_u32(payload, 28)?;
        let remid = c_le_u32(payload, 32)?;
        let extra = payload.get(36..h_length)?;
        push_if(&mut tokens, "msgtype", msgtype, 1);
        push_if(&mut tokens, "dstnodeid", dstnodeid, 2);
        push_if(&mut tokens, "pid", pid, 0);
        push_if(&mut tokens, "lkid", lkid, 0);
        push_if(&mut tokens, "remid", remid, 0);
        push_bytes_if(&mut tokens, "body", extra, &[]);
    }

    let residual = payload.get(h_length..).unwrap_or(&[]).to_vec();
    Some(sd(Protocol::Dlm3, tokens, residual))
}
