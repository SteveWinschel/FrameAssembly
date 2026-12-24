//! X Window System Protocol (X11) (`x11`) reverse decompiler.
//!
//! Standard: X Consortium X11 Core Protocol (TCP 6000..6063).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{
    c_be_u16, c_be_u32, c_le_u16, c_le_u32, push_bytes_if, push_flag_if,
};
use crate::reverse::{ProtocolDissection, push_if, push_str_if};

/// Reads a `u16` at `off` in big- or little-endian order.
fn r_u16(b: &[u8], off: usize, be: bool) -> Option<u16> {
    if be {
        c_be_u16(b, off)
    } else {
        c_le_u16(b, off)
    }
}

/// Reads a `u32` at `off` in big- or little-endian order.
fn r_u32(b: &[u8], off: usize, be: bool) -> Option<u32> {
    if be {
        c_be_u32(b, off)
    } else {
        c_le_u32(b, off)
    }
}

/// Attempts to dissect an `x11` core request back into canonical `.frasm` tokens.
pub(crate) fn dissect_x11(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 4 {
        return None;
    }
    let opcode = *payload.first()?;
    if opcode == 0 || opcode > 127 {
        return None;
    }
    let datafield = *payload.get(1)?;
    let le_words = c_le_u16(payload, 2)?;
    let be_words = c_be_u16(payload, 2)?;
    let le_len = usize::from(le_words).checked_mul(4)?;
    let be_len = usize::from(be_words).checked_mul(4)?;

    let (bigendian, total_len, reqwords_override) = if le_len >= 4 && le_len == payload.len() {
        (false, le_len, None)
    } else if be_len >= 4 && be_len == payload.len() {
        (true, be_len, None)
    } else if le_len >= 4 && le_len < payload.len() {
        (false, le_len, None)
    } else if be_len >= 4 && be_len < payload.len() {
        (true, be_len, None)
    } else if le_words >= 1 && payload.len().is_multiple_of(4) {
        (false, payload.len(), Some(le_words))
    } else {
        return None;
    };

    let body = payload.get(4..total_len)?;
    let mut tokens = String::from("x11");
    push_flag_if(&mut tokens, "bigendian", bigendian);
    push_if(&mut tokens, "opcode", opcode, 43);
    push_if(&mut tokens, "datafield", datafield, 0);
    if let Some(rw) = reqwords_override {
        push_if(&mut tokens, "reqwords", rw, (total_len / 4) as u16);
    }

    let mut pos = 0usize;
    if opcode == 16 && body.len() >= 4 {
        let alen = usize::from(r_u16(body, 0, bigendian)?);
        let a_end = 4usize.checked_add(alen)?;
        if a_end <= body.len() {
            let atom = core::str::from_utf8(body.get(4..a_end)?).ok()?;
            push_str_if(&mut tokens, "atomname", atom, "");
            pos = (a_end + 3) & !3;
        }
    } else if body.len() >= 16 {
        let id1 = r_u32(body, 0, bigendian)?;
        let id2 = r_u32(body, 4, bigendian)?;
        let xpos = r_u16(body, 8, bigendian)? as i16;
        let ypos = r_u16(body, 10, bigendian)? as i16;
        let width = r_u16(body, 12, bigendian)?;
        let height = r_u16(body, 14, bigendian)?;
        if opcode == 62 {
            push_if(&mut tokens, "drawable", id1, 0);
            push_if(&mut tokens, "gcid", id2, 0);
        } else {
            push_if(&mut tokens, "winid", id1, 0);
            push_if(&mut tokens, "parent", id2, 0);
        }
        push_if(&mut tokens, "xpos", xpos, 0);
        push_if(&mut tokens, "ypos", ypos, 0);
        push_if(&mut tokens, "width", width, 1);
        push_if(&mut tokens, "height", height, 1);
        pos = 16;
    }

    if let Some(extra) = body.get(pos..) {
        push_bytes_if(&mut tokens, "bodyhex", extra, &[]);
    }

    Some(ProtocolDissection {
        protocol: Protocol::X11,
        tokens,
        residual_payload: payload.get(total_len..)?.to_vec(),
        explicit_transport: None,
    })
}
