//! Monotone Netsync (`netsync`) reverse decompiler.
//!
//! Standard: Monotone Netsync Wire Protocol (TCP 5253).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u32, push_bool_if};
use crate::reverse::l7::is_printable_ascii_str;
use crate::reverse::{ProtocolDissection, push_if, push_str_if, sd};

/// Decodes a bounded unsigned LEB128 `u32` (at most 5 bytes).
fn read_uleb128(buf: &[u8]) -> Option<(u32, usize)> {
    let mut val = 0u32;
    let mut shift = 0u32;
    for i in 0..5usize {
        let b = *buf.get(i)?;
        let low = u32::from(b & 0x7F);
        if shift == 28 && low > 0x0F {
            return None;
        }
        val |= low << shift;
        if (b & 0x80) == 0 {
            return Some((val, i + 1));
        }
        shift += 7;
    }
    None
}

/// Reads a 1-byte-length-prefixed printable ASCII string from `buf`.
fn read_lstr(buf: &[u8]) -> Option<(&str, &[u8])> {
    let len = usize::from(*buf.first()?);
    let end = 1usize.checked_add(len)?;
    let s = is_printable_ascii_str(buf.get(1..end)?)?;
    Some((s, buf.get(end..)?))
}

/// Attempts to dissect a `netsync` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_netsync(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 11 {
        return None;
    }
    let version = *payload.first()?;
    if version == 0 || version > 10 {
        return None;
    }
    let command = *payload.get(1)?;
    if command > 20 {
        return None;
    }
    let role_byte = *payload.get(2)?;
    let compressed = (role_byte & 0x80) != 0;
    let role = role_byte & 0x7F;
    let (size, used) = read_uleb128(payload.get(3..)?)?;
    let body_start = 3usize.checked_add(used)?;
    let mut t = String::from("netsync");
    push_if(&mut t, "version", version, 4);
    push_if(&mut t, "command", command, 0);
    push_if(&mut t, "role", role, 0);
    push_bool_if(&mut t, "compressed", compressed, false);
    let cksum_off = if size == 0 {
        if payload.get(body_start..body_start.checked_add(3)?)? != [0x00, 0x00, 0x00] {
            return None;
        }
        body_start.checked_add(3)?
    } else {
        let size_len = usize::try_from(size).ok()?;
        let data_end = body_start.checked_add(size_len)?;
        let inner = payload.get(body_start..data_end)?;
        if inner.len() < 7 {
            return None;
        }
        let level = c_be_u32(inner, 0)?;
        let (collection, r1) = read_lstr(inner.get(4..)?)?;
        let (keyname, r2) = read_lstr(r1)?;
        let (errmsg, r3) = read_lstr(r2)?;
        if !r3.is_empty() {
            return None;
        }
        push_if(&mut t, "level", level, 0);
        push_str_if(&mut t, "collection", collection, "");
        push_str_if(&mut t, "keyname", keyname, "");
        push_str_if(&mut t, "errmsg", errmsg, "");
        data_end
    };
    let checksum = c_be_u32(payload, cksum_off)?;
    push_if(&mut t, "checksum", checksum, 0);
    let end = cksum_off.checked_add(4)?;
    Some(sd(Protocol::Netsync, t, payload.get(end..)?.to_vec()))
}
