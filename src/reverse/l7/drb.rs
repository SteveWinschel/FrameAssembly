//! Distributed Ruby (DRb) Protocol (`drb`) reverse decompiler.
//!
//! Standard: Ruby Standard Library DRb Wire Protocol (TCP 8787).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, sd};

/// Reads a bounded big-endian `u32` length-prefixed DRb Marshal field from `buf` at `*off`.
fn read_field<'a>(buf: &'a [u8], off: &mut usize) -> Option<&'a [u8]> {
    let len = usize::try_from(c_be_u32(buf, *off)?).ok()?;
    if !(1..=1024).contains(&len) {
        return None;
    }
    let start = off.checked_add(4)?;
    let end = start.checked_add(len)?;
    let slice = buf.get(start..end)?;
    *off = end;
    Some(slice)
}

/// Attempts to dissect a `drb` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_drb(payload: &[u8]) -> Option<ProtocolDissection> {
    let mut off = 0usize;
    let reftag = read_field(payload, &mut off)?;
    let msgid = read_field(payload, &mut off)?;
    let arglen = read_field(payload, &mut off)?;
    let block = read_field(payload, &mut off)?;
    let def = crate::builders::l7::drb::DEFAULT_MARSHAL;

    let mut t = String::from("drb");
    push_bytes_if(&mut t, "reftag", reftag, def);
    push_bytes_if(&mut t, "msgid", msgid, def);
    push_bytes_if(&mut t, "arglen", arglen, def);
    push_bytes_if(&mut t, "block", block, def);
    Some(sd(
        Protocol::Drb,
        t,
        payload.get(off..).unwrap_or(&[]).to_vec(),
    ))
}
