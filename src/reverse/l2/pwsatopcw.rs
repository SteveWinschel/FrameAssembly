//! MPLS SAToP Pseudowire over UDP (RFC 4553) (`pwsatopcw`) reverse decompiler.
//!
//! Standard: RFC 4553 (SAToP, Structure-Agnostic TDM over Packet).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `pwsatopcw` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_pwsatopcw(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::pwsatopcw::DEFAULT_BODY;
    if payload.len() < 4 || (*payload.first()? >> 4) != 0 {
        return None;
    }
    let b0 = *payload.first()?;
    let bits03 = (b0 >> 4) & 0x0F;
    let flags = b0 & 0x0F;
    let length = *payload.get(1)? & 0x3F;
    let seqno = c_be_u16(payload, 2)?;
    let data = payload.get(4..).unwrap_or(&[]);
    let mut tokens = String::from("pwsatopcw");
    push_if(&mut tokens, "bits03", bits03, 0);
    push_if(&mut tokens, "flags", flags, 0);
    push_if(&mut tokens, "length", length, 0);
    push_if(&mut tokens, "seqno", seqno, 1);
    push_bytes_if(&mut tokens, "data", data, &def[4..]);
    Some(ProtocolDissection {
        protocol: Protocol::Pwsatopcw,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
