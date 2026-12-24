//! eXpressive Internet Protocol (XIP, 0xC0DE) (`xip`) reverse decompiler.
//!
//! Standard: CMU XIA / XIP (EtherType 0xC0DE).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect an `xip` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_xip(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l3::xip::DEFAULT_BODY;
    if payload.len() < 5 {
        return None;
    }
    let version = (*payload.first()? >> 4) & 0x0F;
    let nxthdr = *payload.get(1)?;
    let paylen = c_be_u16(payload, 2)?;
    let hlim = *payload.get(4)?;
    let xipdata = payload.get(5..).unwrap_or(&[]);
    let mut tokens = String::from("xip");
    push_if(&mut tokens, "version", version, 1);
    push_if(&mut tokens, "nxthdr", nxthdr, 0);
    push_if(&mut tokens, "paylen", paylen, 0x0026);
    push_if(&mut tokens, "hlim", hlim, 64);
    push_bytes_if(&mut tokens, "xipdata", xipdata, &def[5..]);
    Some(ProtocolDissection {
        protocol: Protocol::Xip,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
