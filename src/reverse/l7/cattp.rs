//! Card Application Toolkit Transport Protocol (`cattp`) reverse decompiler.
//!
//! Standard: ETSI TS 102 127 CAT-TP Transport Protocol.

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::builders::carriers::internet_checksum;
use crate::reverse::carriers::{c_be_u16, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_hex, push_if, sd};

/// Attempts to dissect a `cattp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_cattp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 18 {
        return None;
    }
    let flags = *payload.first()?;
    let hlen = *payload.get(3)?;
    if hlen < 18 {
        return None;
    }
    let csport = c_be_u16(payload, 4)?;
    let cdport = c_be_u16(payload, 6)?;
    let datalen = usize::from(c_be_u16(payload, 8)?);
    let seqno = c_be_u16(payload, 10)?;
    let ackno = c_be_u16(payload, 12)?;
    let winsize = c_be_u16(payload, 14)?;
    let checksum = c_be_u16(payload, 16)?;
    let end = 18usize.checked_add(datalen)?;
    let body = payload.get(18..end)?;

    let mut check_buf = Vec::with_capacity(end);
    check_buf.extend_from_slice(payload.get(0..16)?);
    check_buf.extend_from_slice(&[0x00, 0x00]);
    check_buf.extend_from_slice(body);
    let expected_csum = internet_checksum(&check_buf);

    let mut t = String::from("cattp");
    push_hex(&mut t, "flags", u64::from(flags), 0x08, 2);
    push_if(&mut t, "hlen", hlen, 18);
    push_if(&mut t, "csport", csport, 1000);
    push_if(&mut t, "cdport", cdport, 1000);
    push_if(&mut t, "seqno", seqno, 0);
    push_if(&mut t, "ackno", ackno, 0);
    push_if(&mut t, "winsize", winsize, 0);
    push_hex(
        &mut t,
        "checksum",
        u64::from(checksum),
        u64::from(expected_csum),
        4,
    );
    push_bytes_if(&mut t, "body", body, &[]);
    Some(sd(
        Protocol::Cattp,
        t,
        payload.get(end..).unwrap_or(&[]).to_vec(),
    ))
}
