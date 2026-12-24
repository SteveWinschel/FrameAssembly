//! ITU-T T.124 Generic Conference Control (GCC) (`t124`) reverse decompiler.
//!
//! Standard: ITU-T T.124 / MS-RDPBCGR.

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_str_if};

/// Default 5-byte T.124 GCC object key (`00 14 7c 00 01`).
const DEFAULT_KEY: &[u8] = &[0x00, 0x14, 0x7C, 0x00, 0x01];

/// Attempts to dissect a `t124` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_t124(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 123
        || payload.get(..2) != Some(&[0x03, 0x00])
        || payload.get(4..9) != Some(&[0x02, 0xF0, 0x80, 0x7F, 0x65])
    {
        return None;
    }
    let tpkt_len = usize::from(c_be_u16(payload, 2)?);
    if tpkt_len < 123 || tpkt_len > payload.len() {
        return None;
    }
    let body = payload.get(..tpkt_len)?;
    // Defer MS-RDPBCGR MCS Connect-Initial frames carrying a 132-byte `CS_CORE` (`0xC001`) block to `rdp`.
    if tpkt_len > 123 && body.windows(4).any(|w| w == [0x01, 0xC0, 0x84, 0x00]) {
        return None;
    }
    let has_marker = body.windows(DEFAULT_KEY.len()).any(|w| w == DEFAULT_KEY)
        || (tpkt_len == 123 && body.get(100..104) == Some(&[0x04, 0x15, 0x00, 0x05]));
    if !has_marker {
        return None;
    }
    let key = body.get(104..109)?;
    let h221_raw = body.get(118..122)?;
    let h221_trim = match h221_raw.iter().position(|&b| b == 0) {
        Some(idx) => h221_raw.get(..idx)?,
        None => h221_raw,
    };
    let h221 = core::str::from_utf8(h221_trim).ok()?;

    let mut tokens = String::from("t124");
    push_bytes_if(&mut tokens, "key", key, DEFAULT_KEY);
    push_str_if(&mut tokens, "h221", h221, "Duca");

    Some(ProtocolDissection {
        protocol: Protocol::T124,
        tokens,
        residual_payload: payload.get(tpkt_len..)?.to_vec(),
        explicit_transport: None,
    })
}
