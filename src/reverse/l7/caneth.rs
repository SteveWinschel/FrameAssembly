//! Controller Area Network over Ethernet (`caneth`) reverse decompiler.
//!
//! Standard: CANETH / ISO 11898 CAN-over-UDP Tunnel (UDP 11898).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_hex, push_if, push_str_if, sd};

/// Attempts to dissect a `caneth` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_caneth(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 12 {
        return None;
    }
    let magic_bytes = payload.get(0..8)?;
    let trimmed = match magic_bytes.iter().position(|&b| b == 0) {
        Some(n) => magic_bytes.get(..n)?,
        None => magic_bytes,
    };
    let magic = core::str::from_utf8(trimmed).ok()?;
    if magic.is_empty() || !magic.is_ascii() {
        return None;
    }
    let version = *payload.get(8)?;
    let frames = *payload.get(9)?;
    let options = c_be_u16(payload, 10)?;
    let data = payload.get(12..).unwrap_or(&[]);

    let mut t = String::from("caneth");
    push_str_if(&mut t, "magic", magic, "ISO11898");
    push_if(&mut t, "version", version, 1);
    push_if(&mut t, "frames", frames, 0);
    push_hex(&mut t, "options", u64::from(options), 0, 4);
    push_bytes_if(&mut t, "data", data, &[]);
    Some(sd(Protocol::Caneth, t, Vec::new()))
}
