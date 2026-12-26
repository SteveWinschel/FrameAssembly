//! Chaosnet (CHAOS) (`chaos`) reverse decompiler.
//!
//! Standard: MIT AI Memo 628 / Moon 1981 (IANA 16 / EtherType 0x0804).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `chaos` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_chaos(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l3::chaos::DEFAULT_BODY;
    let body = payload.get(..def.len())?;
    if body.get(1) != def.get(1) {
        return None;
    }
    let opcode = *body.first()?;
    let word1 = u16::from_be_bytes(body.get(2..4)?.try_into().ok()?);
    let fwdcnt = u8::try_from((word1 >> 12) & 0x0F).ok()?;
    let bytecnt = word1 & 0x0FFF;
    let dstaddr = u16::from_be_bytes(body.get(4..6)?.try_into().ok()?);
    let dstidx = u16::from_be_bytes(body.get(6..8)?.try_into().ok()?);
    let srcaddr = u16::from_be_bytes(body.get(8..10)?.try_into().ok()?);
    let srcidx = u16::from_be_bytes(body.get(10..12)?.try_into().ok()?);
    let pktnum = u16::from_be_bytes(body.get(12..14)?.try_into().ok()?);
    let ackpkt = u16::from_be_bytes(body.get(14..16)?.try_into().ok()?);

    let mut tokens = String::from("chaos");
    push_if(&mut tokens, "opcode", opcode, 1);
    push_if(&mut tokens, "fwdcnt", fwdcnt, 0);
    push_if(&mut tokens, "bytecnt", bytecnt, 0x0201);
    push_if(&mut tokens, "dstaddr", dstaddr, 0);
    push_if(&mut tokens, "dstidx", dstidx, 0x0101);
    push_if(&mut tokens, "srcaddr", srcaddr, 0);
    push_if(&mut tokens, "srcidx", srcidx, 0x0100);
    push_if(&mut tokens, "pktnum", pktnum, 0);
    push_if(&mut tokens, "ackpkt", ackpkt, 0);
    Some(ProtocolDissection {
        protocol: Protocol::Chaos,
        tokens,
        residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
