//! Cisco GED-125 Protocol (`ged125`) reverse decompiler.
//!
//! Standard: Cisco ICM GED-125 VRU/PG Interface Specification.

use alloc::string::String;
use core::fmt::Write as _;

use crate::ast::Protocol;
use crate::reverse::carriers::c_be_u32;
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Ordered optional tail field keywords encoded after `invokeid`.
const TAIL_FIELDS: [&str; 8] = [
    "dialogueid",
    "sendseqno",
    "status",
    "version",
    "idletimeout",
    "causecode",
    "serviceid",
    "callid",
];

/// Attempts to dissect a `ged125` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ged125(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 12 {
        return None;
    }
    let msg_len = c_be_u32(payload, 0)?;
    if msg_len < 4 || (msg_len % 4) != 0 {
        return None;
    }
    let tail_count = usize::try_from((msg_len - 4) / 4).ok()?;
    let total_len = 12usize.checked_add(tail_count.checked_mul(4)?)?;
    if tail_count > TAIL_FIELDS.len() || total_len > payload.len() {
        return None;
    }
    let msgval = c_be_u32(payload, 4)?;
    let invokeid = c_be_u32(payload, 8)?;

    let mut out = String::from("ged125");
    push_if(&mut out, "msgval", msgval, 5);
    push_if(&mut out, "invokeid", invokeid, 1);
    let mut last_non_zero = 0usize;
    let mut vals = [0u32; 8];
    for (idx, val) in vals.iter_mut().enumerate().take(tail_count) {
        *val = c_be_u32(payload, 12 + idx * 4)?;
        if *val != 0 {
            last_non_zero = idx + 1;
        }
    }
    for (idx, kw) in TAIL_FIELDS.iter().enumerate().take(tail_count) {
        if vals[idx] != 0 || idx + 1 == tail_count || idx < last_non_zero {
            let _ = write!(out, " {kw} {}", vals[idx]);
        }
    }
    Some(sd(
        Protocol::Ged125,
        out,
        payload.get(total_len..).unwrap_or(&[]).to_vec(),
    ))
}
