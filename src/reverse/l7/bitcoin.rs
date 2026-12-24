//! Bitcoin P2P Network Protocol (`bitcoin`) reverse decompiler.
//!
//! Standard: Bitcoin Core P2P Protocol (TCP 8333 mainnet).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u32, c_le_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Attempts to dissect a `bitcoin` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_bitcoin(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 24 {
        return None;
    }
    let magic = c_be_u32(payload, 0)?;
    if !matches!(magic, 0xF9BE_B4D9 | 0x0B11_0907 | 0xFABF_B5DA | 0x1C16_3F28) {
        return None;
    }
    let cmd_raw = payload.get(4..16)?;
    let cmd_end = cmd_raw.iter().position(|&b| b == 0).unwrap_or(12);
    let cmd = core::str::from_utf8(cmd_raw.get(..cmd_end)?).ok()?;
    let length = usize::try_from(c_le_u32(payload, 16)?).ok()?;
    let checksum = c_be_u32(payload, 20)?;
    let end = 24usize.checked_add(length)?;
    let body = payload.get(24..end)?;

    let mut t = String::from("bitcoin");
    push_if(&mut t, "magic", magic, 0xF9BE_B4D9);
    push_str_if(&mut t, "cmd", cmd, "verack");
    if !(body.is_empty() && checksum == 0x5DF6_E0E2) {
        push_if(&mut t, "checksum", checksum, 0);
    }
    push_bytes_if(&mut t, "body", body, &[]);
    Some(sd(
        Protocol::Bitcoin,
        t,
        payload.get(end..).unwrap_or(&[]).to_vec(),
    ))
}
