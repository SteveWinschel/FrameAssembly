//! NMEA 0183 Marine GPS/Navigation (`nmea0183`) Layer 7 wire payload builder.
//!
//! Standard: NMEA 0183 Standard v4.11 (ASCII over UDP 10110).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::Nmea0183Spec;
use crate::builders::WireContext;

/// Default zero-modifier `nmea0183` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x24, 0x47, 0x50, 0x47, 0x47, 0x41, 0x2C, 0x31, 0x32, 0x33, 0x35, 0x31, 0x39, 0x2C, 0x34, 0x38,
    0x30, 0x37, 0x2E, 0x30, 0x33, 0x38, 0x2C, 0x4E, 0x2C, 0x30, 0x31, 0x31, 0x33, 0x31, 0x2E, 0x30,
    0x30, 0x30, 0x2C, 0x45, 0x2C, 0x31, 0x2C, 0x30, 0x38, 0x2C, 0x30, 0x2E, 0x39, 0x2C, 0x35, 0x34,
    0x35, 0x2E, 0x34, 0x2C, 0x4D, 0x2C, 0x34, 0x36, 0x2E, 0x39, 0x2C, 0x4D, 0x2C, 0x2C, 0x2A, 0x34,
    0x37, 0x0D, 0x0A,
];

/// Default GGA sentence comma-separated fields.
const DEFAULT_FIELDS: &str = "123519,4807.038,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,";

/// Unescapes a `.frasm` string modifier value.
fn dec(raw: &str) -> String {
    crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw))
}

/// Computes the NMEA 0183 XOR checksum byte over `content`.
fn nmea_xor(content: &[u8]) -> u8 {
    content.iter().fold(0u8, |acc, &b| acc ^ b)
}

/// Builds a `nmea0183` wire payload from `spec` and `payload_bytes`.
pub fn build_nmea0183_payload(
    _ctx: &WireContext<'_>,
    spec: &Nmea0183Spec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == Nmea0183Spec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let talker = spec.talker.map(dec).unwrap_or_else(|| String::from("GP"));
    let sentence = spec
        .sentence
        .map(dec)
        .unwrap_or_else(|| String::from("GGA"));
    let fields = spec
        .fields
        .map(dec)
        .unwrap_or_else(|| String::from(DEFAULT_FIELDS));
    let mut body = String::with_capacity(8 + fields.len());
    if fields.is_empty() {
        let _ = write!(body, "{talker}{sentence}");
    } else {
        let _ = write!(body, "{talker}{sentence},{fields}");
    }

    let override_ck = spec.checksum.map(dec).unwrap_or_default();
    let mut out = Vec::with_capacity(body.len() + 8 + payload_bytes.len());
    out.push(b'$');
    out.extend_from_slice(body.as_bytes());
    out.push(b'*');
    if override_ck.is_empty() {
        let ck = alloc::format!("{:02X}", nmea_xor(body.as_bytes()));
        out.extend_from_slice(ck.as_bytes());
    } else {
        out.extend_from_slice(override_ck.as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(payload_bytes);
    out
}
