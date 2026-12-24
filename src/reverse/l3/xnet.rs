//! Cross Net Debugger (XNET) (`xnet`) reverse decompiler.
//!
//! Standard: IEN 158 (IANA 15).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::c_be_u16;
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect an `xnet` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_xnet(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 6 {
        return None;
    }
    let opcode = *payload.first()?;
    let flags = *payload.get(1)?;
    let sessionid = c_be_u16(payload, 2)?;
    let seqnum = c_be_u16(payload, 4)?;
    let mut tokens = String::from("xnet");
    push_if(&mut tokens, "opcode", opcode, 1);
    push_if(&mut tokens, "flags", flags, 0);
    push_if(&mut tokens, "sessionid", sessionid, 0);
    push_if(&mut tokens, "seqnum", seqnum, 0);
    Some(ProtocolDissection {
        protocol: Protocol::Xnet,
        tokens,
        residual_payload: payload.get(6..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
