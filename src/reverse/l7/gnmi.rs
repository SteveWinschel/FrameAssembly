//! gNMI (gRPC Network Management Interface) (`gnmi`) reverse decompiler.
//!
//! Standard: OpenConfig gNMI Spec v0.10 (<https://github.com/openconfig/reference/blob/master/rpc/gnmi/gnmi-specification.md>).

use alloc::string::String;
use core::fmt::Write as _;

use crate::ast::Protocol;
use crate::builders::l7::gnmi::H2_PREFACE_SETTINGS;
use crate::reverse::carriers::{c_be_u32, push_bytes_if};
use crate::reverse::l7::push_str_mod;
use crate::reverse::{ProtocolDissection, sd};

/// Reads a bounded unsigned LEB128 varint starting at `off`.
fn read_varint(data: &[u8], mut off: usize) -> Option<(u64, usize)> {
    let mut acc = 0u64;
    let mut shift = 0u32;
    for _ in 0..10 {
        let byte = *data.get(off)?;
        off = off.checked_add(1)?;
        acc |= u64::from(byte & 0x7F) << shift;
        if (byte & 0x80) == 0 {
            return Some((acc, off));
        }
        shift = shift.checked_add(7)?;
    }
    None
}

/// Attempts to dissect a `gnmi` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_gnmi(payload: &[u8]) -> Option<ProtocolDissection> {
    if !payload.starts_with(H2_PREFACE_SETTINGS) {
        return None;
    }
    let rest = payload.get(H2_PREFACE_SETTINGS.len()..)?;
    if rest.len() < 9 || *rest.get(3)? != 0x00 || *rest.get(4)? != 0x01 {
        return Some(sd(Protocol::Gnmi, String::from("gnmi"), rest.to_vec()));
    }
    let b0 = usize::from(*rest.first()?);
    let b1 = usize::from(*rest.get(1)?);
    let b2 = usize::from(*rest.get(2)?);
    let frame_len = (b0 << 16) | (b1 << 8) | b2;
    let frame_end = 9usize.checked_add(frame_len)?;
    if frame_len < 5 || frame_end > rest.len() || *rest.get(9)? != 0x00 {
        return Some(sd(Protocol::Gnmi, String::from("gnmi"), rest.to_vec()));
    }
    let streamid = c_be_u32(rest, 5)? & 0x7FFF_FFFF;
    let pb_len = usize::try_from(c_be_u32(rest, 10)?).ok()?;
    if 5usize.checked_add(pb_len)? != frame_len {
        return None;
    }
    let pb = rest.get(14..frame_end)?;
    let mut out = String::from("gnmi");
    let mut pos = 0usize;
    let mut any_field = false;
    while pos < pb.len() {
        let tag = *pb.get(pos)?;
        pos = pos.checked_add(1)?;
        let field_num = tag >> 3;
        let wire = tag & 0x07;
        match (field_num, wire) {
            (1..=4, 2) => {
                let (len_u64, p1) = read_varint(pb, pos)?;
                let len = usize::try_from(len_u64).ok()?;
                let end = p1.checked_add(len)?;
                let text = core::str::from_utf8(pb.get(p1..end)?).ok()?;
                let kw = match field_num {
                    1 => "rpc",
                    2 => "path",
                    3 => "encoding",
                    _ => "submode",
                };
                push_str_mod(&mut out, kw, text);
                pos = end;
                any_field = true;
            }
            (5, 0) => {
                let (interval, p1) = read_varint(pb, pos)?;
                let _ = write!(out, " interval {interval}");
                pos = p1;
                any_field = true;
            }
            (6, 2) => {
                let (len_u64, p1) = read_varint(pb, pos)?;
                let len = usize::try_from(len_u64).ok()?;
                let end = p1.checked_add(len)?;
                let body = pb.get(p1..end)?;
                if body.is_empty() {
                    out.push_str(" body \"\"");
                } else {
                    push_bytes_if(&mut out, "body", body, &[]);
                }
                pos = end;
                any_field = true;
            }
            _ => return None,
        }
    }
    if streamid != 1 || !any_field {
        let _ = write!(out, " streamid {streamid}");
    }
    Some(sd(
        Protocol::Gnmi,
        out,
        rest.get(frame_end..).unwrap_or(&[]).to_vec(),
    ))
}
