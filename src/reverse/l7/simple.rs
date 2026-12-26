//! NATO STANAG 5602 SIMPLE (`simple`) reverse decompiler.
//!
//! Standard: NATO STANAG 5602 (Standard Interface for Multiple Platform Link Evaluation).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_le_u16, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_hex, push_if};

/// Default 2-byte zero payload preserved in `DEFAULT_BODY`.
const DEFAULT_DATA: &[u8] = &[0x00, 0x00];

/// Attempts to dissect a `simple` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_simple(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 14 {
        return None;
    }
    let data_end = payload.len().checked_sub(2)?;
    let expected_csum = payload
        .get(..data_end)?
        .iter()
        .fold(0u16, |acc, &b| acc.wrapping_add(u16::from(b)));
    let actual_csum = c_le_u16(payload, data_end)?;
    if expected_csum != actual_csum {
        return None;
    }
    let sync1 = *payload.first()?;
    let sync2 = *payload.get(1)?;
    let length = c_le_u16(payload, 2)?;
    let seqnum = c_le_u16(payload, 4)?;
    let srcnode = *payload.get(6)?;
    let srcsubnode = *payload.get(7)?;
    let dstnode = *payload.get(8)?;
    let dstsubnode = *payload.get(9)?;
    let pktsize = *payload.get(10)?;
    let pkttype = *payload.get(11)?;
    let data = payload.get(12..data_end)?;
    let default_len = u16::try_from(payload.len()).unwrap_or(u16::MAX);
    if (sync1 != 0x49 || sync2 != 0x36) && length != default_len {
        return None;
    }

    let mut tokens = String::from("simple");
    push_hex(&mut tokens, "sync1", u64::from(sync1), 0x49, 2);
    push_hex(&mut tokens, "sync2", u64::from(sync2), 0x36, 2);
    push_if(&mut tokens, "length", length, default_len);
    push_if(&mut tokens, "seqnum", seqnum, 1);
    push_if(&mut tokens, "srcnode", srcnode, 1);
    push_if(&mut tokens, "srcsubnode", srcsubnode, 1);
    push_if(&mut tokens, "dstnode", dstnode, 2);
    push_if(&mut tokens, "dstsubnode", dstsubnode, 1);
    push_if(&mut tokens, "pktsize", pktsize, 7);
    push_if(&mut tokens, "pkttype", pkttype, 2);
    push_bytes_if(&mut tokens, "data", data, DEFAULT_DATA);

    Some(ProtocolDissection {
        protocol: Protocol::Simple,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
