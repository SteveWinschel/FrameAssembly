//! Internet Fibre Channel Protocol (iFCP) (`ifcp`) reverse decompiler.
//!
//! Standard: RFC 4172 (TCP port 3420).

use alloc::string::String;

use crate::ast::Protocol;
use crate::builders::l7::ifcp::{DEFAULT_EOF, DEFAULT_SOF};
use crate::reverse::carriers::c_be_u32;
use crate::reverse::{ProtocolDissection, push_hex, sd};

/// Attempts to dissect an `ifcp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ifcp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 64
        || payload.get(0..4) != Some(&[0x02, 0x01, 0xFD, 0xFE])
        || payload.get(4..12) != Some(&[0u8; 8])
        || payload.get(12..16) != Some(&[0x00, 0x10, 0xFF, 0xEF])
        || payload.get(16..28) != Some(&[0u8; 12])
        || payload.get(32..60) != Some(&[0u8; 28])
    {
        return None;
    }
    let sof = c_be_u32(payload, 28)?;
    let eof = c_be_u32(payload, 60)?;
    let mut out = String::from("ifcp");
    push_hex(&mut out, "sof", u64::from(sof), u64::from(DEFAULT_SOF), 8);
    push_hex(&mut out, "eof", u64::from(eof), u64::from(DEFAULT_EOF), 8);
    Some(sd(
        Protocol::Ifcp,
        out,
        payload.get(64..).unwrap_or(&[]).to_vec(),
    ))
}
