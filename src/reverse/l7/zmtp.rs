//! ZeroMQ Message Transport Protocol (ZMTP 3.x) (`zmtp`) reverse decompiler.
//!
//! Standard: ZeroMQ RFC 23/37 (ZMTP 3.0/3.1).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::Protocol;
use crate::reverse::carriers::{push_bool_if, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_hex, push_if, push_str_if};

/// Attempts to dissect a `zmtp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_zmtp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 64 || payload.get(1..9)? != [0, 0, 0, 0, 0, 0, 0, 1] {
        return None;
    }
    if payload.get(33..64)? != [0u8; 31] {
        return None;
    }
    let sigprefix = *payload.first()?;
    let sigsuffix = *payload.get(9)?;
    let major = *payload.get(10)?;
    let minor = *payload.get(11)?;
    let mech_slot = payload.get(12..32)?;
    let nul = mech_slot
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(mech_slot.len());
    let mech = core::str::from_utf8(mech_slot.get(..nul)?).ok()?;
    let asserver_b = *payload.get(32)?;
    if asserver_b > 1 {
        return None;
    }

    let mut tokens = String::from("zmtp");
    push_hex(&mut tokens, "sigprefix", u64::from(sigprefix), 0xFF, 2);
    push_hex(&mut tokens, "sigsuffix", u64::from(sigsuffix), 0x7F, 2);
    push_if(&mut tokens, "major", major, 3);
    push_if(&mut tokens, "minor", minor, 0);
    push_str_if(&mut tokens, "mechanism", mech, "NULL");
    push_bool_if(&mut tokens, "asserver", asserver_b != 0, false);

    let tail = payload.get(64..)?;
    if !tail.is_empty() {
        let flags = *tail.first()?;
        let data = tail.get(1..)?;
        if flags != 0 || data.is_empty() {
            let _ = write!(tokens, " flags {flags}");
        }
        push_bytes_if(&mut tokens, "data", data, &[]);
    }

    Some(ProtocolDissection {
        protocol: Protocol::Zmtp,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
