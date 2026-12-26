//! AX/4000 Test Block (`ax4000ip`) reverse decompiler.
//!
//! Standard: Spirent AX/4000 Test Block (Wireshark epan/dissectors/packet-ax4000.c, IP 173 / UDP+TCP 3357).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `ax4000ip` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ax4000ip(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l3::ax4000ip::DEFAULT_BODY;
    let body = payload.get(..def.len())?;
    if body.get(12..) != def.get(12..) {
        return None;
    }
    let chass = *body.first()?;
    let portnum = *body.get(1)?;
    let index = u16::from_be_bytes(body.get(2..4)?.try_into().ok()?);
    let seqnum = u32::from_be_bytes(body.get(4..8)?.try_into().ok()?);
    let tstmp = u32::from_be_bytes(body.get(8..12)?.try_into().ok()?);

    let mut tokens = String::from("ax4000ip");
    push_if(&mut tokens, "chass", chass, 0);
    push_if(&mut tokens, "portnum", portnum, 0);
    push_if(&mut tokens, "index", index, 0);
    push_if(&mut tokens, "seqnum", seqnum, 0);
    push_if(&mut tokens, "tstmp", tstmp, 0);
    Some(ProtocolDissection {
        protocol: Protocol::Ax4000ip,
        tokens,
        residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
