//! Asynchronous Layered Coding (LCT/ALC) (`alc`) reverse decompiler.
//!
//! Standard: RFC 5775 ALC / RFC 5651 LCT Multicast Transport.

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect an `alc` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_alc(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 16 {
        return None;
    }
    let version = payload[0] >> 4;
    if !(1..=2).contains(&version) {
        return None;
    }
    let psi = (payload[1] >> 4) & 0x03;
    let hdrlen = payload[2];
    let codepoint = payload[3];
    let cci = c_be_u32(payload, 4)?;
    let tsi = c_be_u32(payload, 8)?;
    let toi = c_be_u32(payload, 12)?;
    let body = payload.get(16..)?;

    let mut t = String::from("alc");
    push_if(&mut t, "version", version, 1);
    push_if(&mut t, "psi", psi, 2);
    push_if(&mut t, "hdrlen", hdrlen, 4);
    push_if(&mut t, "codepoint", codepoint, 1);
    push_if(&mut t, "cci", cci, 0);
    push_if(&mut t, "tsi", tsi, 1);
    push_if(&mut t, "toi", toi, 1);
    push_bytes_if(&mut t, "body", body, &[]);
    Some(sd(Protocol::Alc, t, alloc::vec::Vec::new()))
}
