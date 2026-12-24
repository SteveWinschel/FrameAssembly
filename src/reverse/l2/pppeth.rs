//! Raw PPP over Ethernet Type (0x880B) (`pppeth`) reverse decompiler.
//!
//! Standard: IEEE EtherType 0x880B / RFC 1661.

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `pppeth` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_pppeth(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::pppeth::DEFAULT_BODY;
    if payload.len() < 2 {
        return None;
    }
    let pppproto = c_be_u16(payload, 0)?;
    let data = payload.get(2..).unwrap_or(&[]);
    let mut tokens = String::from("pppeth");
    push_if(&mut tokens, "pppproto", pppproto, 0xC021);
    push_bytes_if(&mut tokens, "pppdata", data, &def[2..]);
    Some(ProtocolDissection {
        protocol: Protocol::Pppeth,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
