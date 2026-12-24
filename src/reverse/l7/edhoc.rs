//! RFC 9528 EDHOC over CoAP (`edhoc`) reverse decompiler.

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Reads a CBOR unsigned integer (`0..=255`).
fn read_cbor_uint(buf: &[u8]) -> Option<(u8, usize)> {
    let b0 = *buf.first()?;
    if b0 < 24 {
        Some((b0, 1))
    } else if b0 == 0x18 {
        Some((*buf.get(1)?, 2))
    } else {
        None
    }
}

/// Dissects CoAP POST `/.well-known/edhoc` (`Content-Format: 64`) messages.
pub(crate) fn dissect_edhoc(payload: &[u8]) -> Option<ProtocolDissection> {
    const PREFIX: &[u8] = b"\xbb.well-known\x05edhoc\x11\x40\xff";
    if payload.len() < 25 || payload[0] != 0x40 || payload[1] != 0x02 {
        return None;
    }
    let msgid = c_be_u16(payload, 2)?;
    let mut cur = payload.get(4..)?.strip_prefix(PREFIX)?;
    let mut t = String::from("edhoc");
    let prependtrue = cur.first() == Some(&0xF5);
    if prependtrue {
        t.push_str(" prependtrue");
        cur = cur.get(1..)?;
    }
    let (method, u1) = read_cbor_uint(cur)?;
    cur = cur.get(u1..)?;
    let (suite, u2) = read_cbor_uint(cur)?;
    cur = cur.get(u2..)?;
    let b0 = *cur.first()?;
    let (gx_len, hdr_len) = if (0x40..0x58).contains(&b0) {
        (usize::from(b0 - 0x40), 1usize)
    } else if b0 == 0x58 {
        (usize::from(*cur.get(1)?), 2usize)
    } else {
        return None;
    };
    let gx = cur.get(hdr_len..hdr_len.checked_add(gx_len)?)?;
    cur = cur.get(hdr_len + gx_len..)?;
    let (cid, u3) = read_cbor_uint(cur)?;
    let residual = cur.get(u3..)?.to_vec();

    push_if(&mut t, "method", method, 3);
    push_if(&mut t, "suite", suite, 6);
    push_bytes_if(&mut t, "gx", gx, &crate::builders::l7::edhoc::DEFAULT_GX);
    push_if(&mut t, "cid", cid, 14);
    push_if(&mut t, "msgid", msgid, 1);
    Some(sd(Protocol::Edhoc, t, residual))
}
