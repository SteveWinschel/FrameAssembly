//! UDP-based Data Transfer (UDT v4) (`udt`) reverse decompiler.
//!
//! Standard: UDT Protocol Specification (draft-gg-udt-03).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bool_if, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Default 48-byte zero UDT v4 handshake payload preserved in `DEFAULT_BODY`.
const DEFAULT_DATA: &[u8] = &[0u8; 48];

/// Attempts to dissect a `udt` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_udt(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 16 {
        return None;
    }
    let w0 = c_be_u32(payload, 0)?;
    let is_ctrl = (w0 & 0x8000_0000) != 0;
    let timestamp = c_be_u32(payload, 8)?;
    let dstsockid = c_be_u32(payload, 12)?;
    let data = payload.get(16..)?;

    let mut tokens = String::from("udt");
    if is_ctrl {
        let ptype = c_be_u16(payload, 0)? & 0x7FFF;
        let addinfo = c_be_u32(payload, 4)?;
        push_if(&mut tokens, "type", ptype, 0);
        push_if(&mut tokens, "addinfo", addinfo, 0);
    } else {
        let msgno = c_be_u32(payload, 4)? & 0x1FFF_FFFF;
        push_bool_if(&mut tokens, "iscontrol", false, true);
        push_if(&mut tokens, "seqno", w0 & 0x7FFF_FFFF, 0);
        push_if(&mut tokens, "msgno", msgno, 0);
    }
    push_if(&mut tokens, "timestamp", timestamp, 0);
    push_if(&mut tokens, "dstsockid", dstsockid, 0);
    push_bytes_if(&mut tokens, "data", data, DEFAULT_DATA);

    Some(ProtocolDissection {
        protocol: Protocol::Udt,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
