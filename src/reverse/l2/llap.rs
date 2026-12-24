//! AppleTalk LLAP / EtherTalk Wrapper (0x809B) (`llap`) reverse decompiler.
//!
//! Standard: Inside AppleTalk / EtherType 0x809B.

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::c_be_u16;
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect an `llap` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_llap(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::llap::DEFAULT_BODY;
    if payload.len() < 12 {
        return None;
    }
    let dstnode = *payload.first()?;
    let srcnode = *payload.get(1)?;
    let llaptype = *payload.get(2)?;
    let ddplen = c_be_u16(payload, 3)?;
    let ddptype = *payload.get(11)?;
    let mut tokens = String::from("llap");
    push_if(&mut tokens, "dstnode", dstnode, 2);
    push_if(&mut tokens, "srcnode", srcnode, 1);
    push_if(&mut tokens, "llaptype", llaptype, 2);
    push_if(&mut tokens, "ddplen", ddplen, 13);
    push_if(&mut tokens, "ddptype", ddptype, 5);
    let resid_start =
        if payload.len() >= def.len() && payload.get(12..def.len()) == def.get(12..def.len()) {
            def.len()
        } else {
            12usize
        };
    Some(ProtocolDissection {
        protocol: Protocol::Llap,
        tokens,
        residual_payload: payload.get(resid_start..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
