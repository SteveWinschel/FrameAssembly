//! Network Virtualization Using GRE (NVGRE) (`nvgre`) reverse decompiler.
//!
//! Standard: RFC 7637 (IP proto 47, GRE K=1, Protocol=0x6558).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect an `nvgre` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_nvgre(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l3::nvgre::DEFAULT_BODY;
    if payload.len() < 8 || c_be_u16(payload, 0)? != 0x2000 || c_be_u16(payload, 2)? != 0x6558 {
        return None;
    }
    let vsid = (u32::from(*payload.get(4)?) << 16)
        | (u32::from(*payload.get(5)?) << 8)
        | u32::from(*payload.get(6)?);
    let flowid = *payload.get(7)?;
    let inner = payload.get(8..).unwrap_or(&[]);
    let mut tokens = String::from("nvgre");
    push_if(&mut tokens, "vsid", vsid, 100);
    push_if(&mut tokens, "flowid", flowid, 0);
    push_bytes_if(&mut tokens, "innerframe", inner, &def[8..]);
    Some(ProtocolDissection {
        protocol: Protocol::Nvgre,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
