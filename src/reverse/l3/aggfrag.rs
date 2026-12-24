//! AGGFRAG / IP-TFS Payload Header (RFC 9347) (`aggfrag`) reverse decompiler.
//!
//! Standard: RFC 9347 (IANA 144).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect an `aggfrag` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_aggfrag(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l3::aggfrag::DEFAULT_BODY;
    if payload.len() < 4 {
        return None;
    }
    let subtype = *payload.first()?;
    let flags = *payload.get(1)?;
    let blkoffset = c_be_u16(payload, 2)?;
    let datablock = payload.get(4..).unwrap_or(&[]);
    let mut tokens = String::from("aggfrag");
    push_if(&mut tokens, "subtype", subtype, 0);
    push_if(&mut tokens, "flags", flags, 0);
    push_if(&mut tokens, "blkoffset", blkoffset, 0);
    push_bytes_if(&mut tokens, "datablock", datablock, &def[4..]);
    Some(ProtocolDissection {
        protocol: Protocol::Aggfrag,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
