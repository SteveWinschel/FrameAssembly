//! Multicast Transport Protocol (MTP) (`mtp`) reverse decompiler.
//!
//! Standard: RFC 1301 (IANA 92).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32};
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect an `mtp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_mtp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 28 {
        return None;
    }
    let version = *payload.first()?;
    let pkttype = *payload.get(1)?;
    let modifier = *payload.get(2)?;
    let subchan = *payload.get(3)?;
    let srcconn = c_be_u32(payload, 4)?;
    let dstconn = c_be_u32(payload, 8)?;
    let accept = c_be_u32(payload, 12)?;
    let heartbeat = c_be_u32(payload, 16)?;
    let windowval = c_be_u16(payload, 24)?;
    let retention = c_be_u16(payload, 26)?;
    let mut tokens = String::from("mtp");
    push_if(&mut tokens, "version", version, 1);
    push_if(&mut tokens, "pkttype", pkttype, 0);
    push_if(&mut tokens, "modifier", modifier, 0);
    push_if(&mut tokens, "subchan", subchan, 0);
    push_if(&mut tokens, "srcconn", srcconn, 1);
    push_if(&mut tokens, "dstconn", dstconn, 0);
    push_if(&mut tokens, "accept", accept, 0);
    push_if(&mut tokens, "heartbeat", heartbeat, 1000);
    push_if(&mut tokens, "windowval", windowval, 16);
    push_if(&mut tokens, "retention", retention, 10);
    Some(ProtocolDissection {
        protocol: Protocol::Mtp,
        tokens,
        residual_payload: payload.get(28..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
