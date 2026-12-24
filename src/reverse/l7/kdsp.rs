//! Kismet Drone/Server Protocol (`kdsp`) reverse decompiler.
//!
//! Standard: Kismet Drone/Server Binary Protocol (KDSP, TCP 2502).

use alloc::string::String;
use core::fmt::Write as _;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::c_be_u32;

/// Attempts to dissect a `kdsp` 12-byte wire header back into canonical `.frasm` tokens.
pub(crate) fn dissect_kdsp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 12 || c_be_u32(payload, 0)? != 0xDECA_FBAD || c_be_u32(payload, 8)? != 0 {
        return None;
    }
    let command = c_be_u32(payload, 4)?;
    let mut out = String::from("kdsp");
    if command != 0 {
        let _ = write!(out, " command {command}");
    }
    Some(ProtocolDissection {
        protocol: Protocol::Kdsp,
        tokens: out,
        residual_payload: payload.get(12..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
