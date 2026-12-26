//! ISO 8583-1 Financial Card Message (`iso8583`) reverse decompiler.
//!
//! Standard: ISO 8583-1 (Financial Transaction Card Originated Messages).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_le_u16, push_flag_if};
use crate::reverse::{ProtocolDissection, push_str_if, sd};

/// Attempts to dissect an `iso8583` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_iso8583(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 22 {
        return None;
    }
    let le_len = usize::from(c_le_u16(payload, 0)?);
    let be_len = usize::from(c_be_u16(payload, 0)?);
    let avail = payload.len().checked_sub(2)?;
    let (msg_len, bigendian) = if le_len >= 20 && le_len <= avail {
        (le_len, false)
    } else if be_len >= 20 && be_len <= avail {
        (be_len, true)
    } else {
        return None;
    };
    let end = 2usize.checked_add(msg_len)?;
    let body = payload.get(2..end)?;
    let mti_bytes = body.get(0..4)?;
    let bm1_bytes = body.get(4..20)?;
    if !mti_bytes.iter().all(u8::is_ascii_digit) || !bm1_bytes.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    let mti = core::str::from_utf8(mti_bytes).ok()?;
    let bitmap1 = core::str::from_utf8(bm1_bytes).ok()?;
    let has_bm2 = matches!(
        bm1_bytes.first(),
        Some(b'8'..=b'9' | b'a'..=b'f' | b'A'..=b'F')
    );
    let (bitmap2, fields_off) = if has_bm2 && body.len() >= 36 {
        let bm2_bytes = body.get(20..36)?;
        if bm2_bytes.iter().all(u8::is_ascii_hexdigit) {
            (core::str::from_utf8(bm2_bytes).ok()?, 36usize)
        } else {
            ("", 20usize)
        }
    } else {
        ("", 20usize)
    };
    let fields = core::str::from_utf8(body.get(fields_off..)?).ok()?;

    let mut out = String::from("iso8583");
    push_str_if(&mut out, "mti", mti, "0200");
    push_str_if(&mut out, "bitmap1", bitmap1, "0000000000000000");
    push_str_if(&mut out, "bitmap2", bitmap2, "");
    push_str_if(&mut out, "fields", fields, "");
    push_flag_if(&mut out, "bigendian", bigendian);
    Some(sd(
        Protocol::Iso8583,
        out,
        payload.get(end..).unwrap_or(&[]).to_vec(),
    ))
}
