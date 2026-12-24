//! Homa Low-Latency Datacenter Transport (`homa`) reverse decompiler.
//!
//! Standard: draft-ousterhout-tsvwg-homa / Ousterhout HomaModule (IANA 146).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, c_be_u64};
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `homa` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_homa(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 28 {
        return None;
    }
    let hsport = c_be_u16(payload, 0)?;
    let hdport = c_be_u16(payload, 2)?;
    let hseq = c_be_u32(payload, 4)?;
    let htype = *payload.get(11)?;
    let doff = *payload.get(12)?;
    let hflags = *payload.get(13)?;
    let hwindow = c_be_u16(payload, 14)?;
    let checksum = c_be_u16(payload, 16)?;
    let senderid = c_be_u64(payload, 20)?;
    let mut tokens = String::from("homa");
    push_if(&mut tokens, "hsport", hsport, 40000);
    push_if(&mut tokens, "hdport", hdport, 4000);
    push_if(&mut tokens, "hseq", hseq, 0);
    push_if(&mut tokens, "htype", htype, 0x10);
    push_if(&mut tokens, "doff", doff, 0x60);
    push_if(&mut tokens, "hflags", hflags, 0);
    push_if(&mut tokens, "hwindow", hwindow, 0);
    push_if(&mut tokens, "checksum", checksum, 0);
    push_if(&mut tokens, "senderid", senderid, 1);
    Some(ProtocolDissection {
        protocol: Protocol::Homa,
        tokens,
        residual_payload: payload.get(28..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
