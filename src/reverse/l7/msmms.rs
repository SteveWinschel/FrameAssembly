//! Microsoft Media Server Protocol (MMS) (`msmms`) reverse decompiler.
//!
//! Standard: MS-MMSP (TCP/UDP `1755`, signature `0xB00BFACE`).

use crate::ast::Protocol;
use crate::reverse::carriers::{c_le_u16, c_le_u32, c_le_u64};
use crate::reverse::{ProtocolDissection, bytes_to_hex_lower, push_if, sd};
use alloc::string::String;
use core::fmt::Write as _;

/// Default 8-byte trailing data field.
const DEFAULT_DATA: &[u8] = &[0; 8];

/// Attempts to dissect an `msmms` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_msmms(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 16 || payload.get(4..8) != Some(&[0xCE, 0xFA, 0x0B, 0xB0]) {
        return None;
    }
    let rep = c_le_u32(payload, 0)?;
    let sig = c_le_u32(payload, 4)?;
    let rem_len = usize::try_from(c_le_u32(payload, 8)?).ok()?;
    let end = 16usize.checked_add(rem_len)?;
    if end > payload.len() {
        return None;
    }
    let protoid = c_le_u32(payload, 12)?;

    let mut t = String::from("msmms");
    push_if(&mut t, "rep", rep, 1);
    push_if(&mut t, "signature", sig, 0xB00B_FACE);
    push_if(&mut t, "protoid", protoid, 0x2053_4D4D);

    if end >= 40 {
        push_if(&mut t, "blocks", c_le_u32(payload, 16)?, 2);
        push_if(&mut t, "seqno", c_le_u32(payload, 20)?, 0);
        push_if(&mut t, "timestamp", c_le_u64(payload, 24)?, 0x0003_0001);
        push_if(&mut t, "prefix", c_le_u32(payload, 32)?, 0);
        push_if(&mut t, "cmd", c_le_u16(payload, 36)?, 0);
        push_if(&mut t, "cmddir", c_le_u16(payload, 38)?, 0);
        let data = payload.get(40..end)?;
        if data != DEFAULT_DATA {
            let _ = write!(t, " data \"{}\"", bytes_to_hex_lower(data));
        }
    }

    Some(sd(
        Protocol::Msmms,
        t,
        payload.get(end..).unwrap_or(&[]).to_vec(),
    ))
}
