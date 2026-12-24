//! NMEA 0183 Marine GPS/Navigation (`nmea0183`) reverse decompiler.
//!
//! Standard: NMEA 0183 Standard v4.11 (ASCII over UDP 10110).

use alloc::format;
use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, push_str_if};

/// Default GGA sentence comma-separated fields.
const DEFAULT_FIELDS: &str = "123519,4807.038,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,";

/// Attempts to dissect a `nmea0183` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_nmea0183(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.first() != Some(&b'$') {
        return None;
    }
    let crlf = payload.windows(2).position(|w| w == b"\r\n")?;
    let line = core::str::from_utf8(payload.get(1..crlf)?).ok()?;
    let (body, ck_str) = line.rsplit_once('*')?;
    if body.len() < 5 {
        return None;
    }
    let (hdr, fields) = match body.split_once(',') {
        Some((h, f)) => (h, f),
        None => (body, ""),
    };
    if hdr.len() != 5 {
        return None;
    }
    let talker = hdr.get(..2)?;
    let sentence = hdr.get(2..5)?;
    let expected = format!("{:02X}", body.bytes().fold(0u8, |a, b| a ^ b));

    let mut tokens = String::from("nmea0183");
    push_str_if(&mut tokens, "talker", talker, "GP");
    push_str_if(&mut tokens, "sentence", sentence, "GGA");
    push_str_if(&mut tokens, "fields", fields, DEFAULT_FIELDS);
    if !ck_str.eq_ignore_ascii_case(&expected) {
        push_str_if(&mut tokens, "checksum", ck_str, "");
    }

    Some(ProtocolDissection {
        protocol: Protocol::Nmea0183,
        tokens,
        residual_payload: payload.get(crlf + 2..)?.to_vec(),
        explicit_transport: None,
    })
}
