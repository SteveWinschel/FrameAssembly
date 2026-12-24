//! Network Voice Protocol II (NVP-II) (`nvp2`) reverse decompiler.
//!
//! Standard: RFC 741 (IANA 11).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect an `nvp2` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_nvp2(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 4 {
        return None;
    }
    let cmd = *payload.first()?;
    let subcmd = *payload.get(1)?;
    let pktlen = c_be_u16(payload, 2)?;
    let samples = payload.get(4..).unwrap_or(&[]);
    let mut tokens = String::from("nvp2");
    push_if(&mut tokens, "cmd", cmd, 16);
    push_if(&mut tokens, "subcmd", subcmd, 0);
    push_if(&mut tokens, "pktlen", pktlen, 4);
    push_bytes_if(&mut tokens, "samples", samples, &[]);
    Some(ProtocolDissection {
        protocol: Protocol::Nvp2,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
