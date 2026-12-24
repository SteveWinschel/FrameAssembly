//! Veritas Low Latency Transport (LLT) (`llt`) reverse decompiler.
//!
//! Standard: Veritas Cluster Server LLT Wire Format (0xCAFE).

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::{c_be_u16, c_be_u32};
use crate::reverse::push_if;
use alloc::string::String;

/// Attempts to dissect a `llt` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_llt(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 18 {
        return None;
    }
    let ver = *payload.first()?;
    let flags = *payload.get(1)?;
    let msgtype = *payload.get(2)?;
    let port = *payload.get(3)?;
    let clusterid = c_be_u16(payload, 4)?;
    let nodeid = *payload.get(6)?;
    let dstnode = *payload.get(7)?;
    let linkid = *payload.get(8)?;
    let seqnum = c_be_u32(payload, 10)?;
    let ackseq = c_be_u32(payload, 14)?;
    let mut tokens = String::from("llt");
    push_if(&mut tokens, "version", ver, 5);
    push_if(&mut tokens, "flags", flags, 0);
    push_if(&mut tokens, "msgtype", msgtype, 1);
    push_if(&mut tokens, "port", port, 0);
    push_if(&mut tokens, "clusterid", clusterid, 0);
    push_if(&mut tokens, "nodeid", nodeid, 0);
    push_if(&mut tokens, "dstnode", dstnode, 0);
    push_if(&mut tokens, "linkid", linkid, 0);
    push_if(&mut tokens, "seqnum", seqnum, 0);
    push_if(&mut tokens, "ackseq", ackseq, 0);
    let consumed = 46usize.min(payload.len());
    Some(ProtocolDissection {
        protocol: Protocol::Llt,
        tokens,
        residual_payload: payload.get(consumed..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
