//! AUTOSAR Diagnostic Log and Trace (`dlt`) reverse decompiler.
//!
//! Standard: AUTOSAR R20-11 Diagnostic Log and Trace (DLT) (UDP/TCP 3490).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_hex, push_if, push_str_if, sd};

/// Parses a NUL-padded 4-byte ASCII identifier.
fn parse_id4(bytes: &[u8]) -> Option<&str> {
    let trimmed = match bytes.iter().position(|&b| b == 0) {
        Some(n) => bytes.get(..n)?,
        None => bytes,
    };
    let s = core::str::from_utf8(trimmed).ok()?;
    if !s.is_ascii() {
        return None;
    }
    Some(s)
}

/// Attempts to dissect a `dlt` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_dlt(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 26 {
        return None;
    }
    let htyp = *payload.first()?;
    let mcnt = *payload.get(1)?;
    let length = usize::from(c_be_u16(payload, 2)?);
    if length < 26 || length > payload.len() {
        return None;
    }
    let ecuid = parse_id4(payload.get(4..8)?)?;
    let sessionid = c_be_u32(payload, 8)?;
    let timestamp = c_be_u32(payload, 12)?;
    let msin = *payload.get(16)?;
    let noar = *payload.get(17)?;
    let appid = parse_id4(payload.get(18..22)?)?;
    let ctxid = parse_id4(payload.get(22..26)?)?;
    let body = payload.get(26..length)?;

    let mut t = String::from("dlt");
    push_hex(&mut t, "htyp", u64::from(htyp), 0x35, 2);
    push_if(&mut t, "mcnt", mcnt, 0);
    push_str_if(&mut t, "ecuid", ecuid, "ECU1");
    push_if(&mut t, "sessionid", sessionid, 1);
    push_if(&mut t, "timestamp", timestamp, 100);
    push_hex(&mut t, "msin", u64::from(msin), 0x41, 2);
    push_if(&mut t, "noar", noar, 1);
    push_str_if(&mut t, "appid", appid, "APP1");
    push_str_if(&mut t, "ctxid", ctxid, "CTX1");
    push_bytes_if(&mut t, "body", body, &[]);
    Some(sd(
        Protocol::Dlt,
        t,
        payload.get(length..).unwrap_or(&[]).to_vec(),
    ))
}
