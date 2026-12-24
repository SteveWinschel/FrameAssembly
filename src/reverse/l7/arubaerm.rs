//! Aruba Encapsulated Remote Mirroring (`arubaerm`) reverse decompiler.
//!
//! Standard: Aruba ERM PCAP-Type-0 Mirroring (UDP 5555).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect an `arubaerm` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_arubaerm(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 16 {
        return None;
    }
    // Disjoint from RFC 3320 SigComp (0xF8..=0xFF) on UDP 5555.
    if (payload[0] & 0xF8) == 0xF8 {
        return None;
    }
    let tssec = c_be_u32(payload, 0)?;
    let tsusec = c_be_u32(payload, 4)?;
    let incllen = c_be_u32(payload, 8)?;
    let origlen = c_be_u32(payload, 12)?;
    let frame_end = 16usize.checked_add(usize::try_from(incllen).ok()?)?;
    if frame_end > payload.len() {
        return None;
    }
    let rawframe = payload.get(16..frame_end)?;

    let mut t = String::from("arubaerm");
    push_if(&mut t, "tssec", tssec, 1_700_000_000);
    push_if(&mut t, "tsusec", tsusec, 0);
    if origlen != incllen {
        push_if(&mut t, "origlen", origlen, 0);
    }
    push_bytes_if(&mut t, "rawframe", rawframe, &[]);
    Some(sd(
        Protocol::Arubaerm,
        t,
        payload.get(frame_end..).unwrap_or(&[]).to_vec(),
    ))
}
