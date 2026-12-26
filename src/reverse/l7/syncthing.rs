//! Syncthing Block Exchange Protocol (BEP v1) (`syncthing`) reverse decompiler.
//!
//! Standard: Syncthing BEP v1 Spec (<https://docs.syncthing.net/specs/bep-v1.html>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_hex, push_str_if};

/// Reads a bounded protobuf length-delimited UTF-8 string starting at `pos`.
fn read_pb_str<'a>(buf: &'a [u8], pos: &mut usize) -> Option<&'a str> {
    let mut len = 0usize;
    let mut shift = 0u32;
    loop {
        let b = *buf.get(*pos)?;
        *pos = pos.checked_add(1)?;
        len |= usize::from(b & 0x7F).checked_shl(shift)?;
        if (b & 0x80) == 0 {
            break;
        }
        shift = shift.checked_add(7)?;
        if shift >= 28 {
            return None;
        }
    }
    let end = pos.checked_add(len)?;
    let s = core::str::from_utf8(buf.get(*pos..end)?).ok()?;
    *pos = end;
    Some(s)
}

/// Attempts to dissect a `syncthing` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_syncthing(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 6 {
        return None;
    }
    let magic = c_be_u32(payload, 0)?;
    let pb_len = usize::from(c_be_u16(payload, 4)?);
    let end = 6usize.checked_add(pb_len)?;
    let pb = payload.get(6..end)?;
    if magic != 0x2EA7_D90B && !pb.starts_with(&[0x0A]) {
        return None;
    }

    let mut tokens = String::from("syncthing");
    push_hex(&mut tokens, "magic", u64::from(magic), 0x2EA7_D90B, 8);

    let mut pos = 0usize;
    let mut dev = "";
    let mut cn = "";
    let mut cv = "";
    let mut ok = true;
    while pos < pb.len() {
        let tag = *pb.get(pos)?;
        pos = pos.checked_add(1)?;
        match tag {
            0x0A => match read_pb_str(pb, &mut pos) {
                Some(s) => dev = s,
                None => {
                    ok = false;
                    break;
                }
            },
            0x12 => match read_pb_str(pb, &mut pos) {
                Some(s) => cn = s,
                None => {
                    ok = false;
                    break;
                }
            },
            0x1A => match read_pb_str(pb, &mut pos) {
                Some(s) => cv = s,
                None => {
                    ok = false;
                    break;
                }
            },
            _ => {
                ok = false;
                break;
            }
        }
    }
    if ok && pos == pb.len() && !pb.is_empty() {
        push_str_if(&mut tokens, "devicename", dev, "node1");
        push_str_if(&mut tokens, "clientname", cn, "");
        push_str_if(&mut tokens, "clientver", cv, "");
    } else {
        push_bytes_if(&mut tokens, "body", pb, &[]);
    }

    Some(ProtocolDissection {
        protocol: Protocol::Syncthing,
        tokens,
        residual_payload: payload.get(end..)?.to_vec(),
        explicit_transport: None,
    })
}
