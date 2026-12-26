//! Xerox PARC Universal Packet (PUP) (`pup`) reverse decompiler.
//!
//! Standard: Boggs et al., IEEE Trans. Comm. 1980 (IANA 12).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `pup` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_pup(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l3::pup::DEFAULT_BODY;
    let body = payload.get(..def.len())?;
    let puplen = u16::from_be_bytes(body.get(0..2)?.try_into().ok()?);
    if puplen < 22 {
        return None;
    }
    let tctrl = *body.get(2)?;
    let ptype = *body.get(3)?;
    let pupid = u32::from_be_bytes(body.get(4..8)?.try_into().ok()?);
    let dstnet = *body.get(8)?;
    let dsthost = *body.get(9)?;
    let dstsock = u32::from_be_bytes(body.get(10..14)?.try_into().ok()?);
    let srcnet = *body.get(14)?;
    let srchost = *body.get(15)?;
    let srcsock = u32::from_be_bytes(body.get(16..20)?.try_into().ok()?);
    let checksum = u16::from_be_bytes(body.get(20..22)?.try_into().ok()?);

    let mut tokens = String::from("pup");
    push_if(&mut tokens, "puplen", puplen, 0x0016);
    push_if(&mut tokens, "tctrl", tctrl, 0);
    push_if(&mut tokens, "ptype", ptype, 1);
    push_if(&mut tokens, "pupid", pupid, 0x0002_0001);
    push_if(&mut tokens, "dstnet", dstnet, 0);
    push_if(&mut tokens, "dsthost", dsthost, 1);
    push_if(&mut tokens, "dstsock", dstsock, 0x0001_0000);
    push_if(&mut tokens, "srcnet", srcnet, 0);
    push_if(&mut tokens, "srchost", srchost, 0);
    push_if(&mut tokens, "srcsock", srcsock, 0);
    push_if(&mut tokens, "checksum", checksum, 0);
    Some(ProtocolDissection {
        protocol: Protocol::Pup,
        tokens,
        residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
