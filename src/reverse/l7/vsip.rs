//! Video Services over IP (VSIP) (`vsip`) reverse decompiler.
//!
//! Standard: Verint/VSIP Video Surveillance Protocol (Wireshark packet-vsip.c).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Default VSIP command payload bytes (8 zero bytes).
const DEFAULT_DATA: &[u8] = &[0u8; 8];

/// Attempts to dissect a `vsip` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_vsip(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 10 || *payload.first()? != 1 {
        return None;
    }
    let flags = *payload.get(1)?;
    let msgtype = c_be_u16(payload, 2)?;
    let msglen = usize::from(c_be_u16(payload, 4)?);
    let end = 6usize.checked_add(msglen)?;
    let data = payload.get(6..end)?;
    let residual = payload.get(end..)?;

    let mut tokens = String::from("vsip");
    push_if(&mut tokens, "flags", flags, 0);
    push_if(&mut tokens, "msgtype", msgtype, 1);
    push_bytes_if(&mut tokens, "data", data, DEFAULT_DATA);

    Some(ProtocolDissection {
        protocol: Protocol::Vsip,
        tokens,
        residual_payload: residual.to_vec(),
        explicit_transport: None,
    })
}
