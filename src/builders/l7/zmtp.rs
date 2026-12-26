//! ZeroMQ Message Transport Protocol (ZMTP 3.x) (`zmtp`) Layer 7 wire payload builder.
//!
//! Standard: ZeroMQ RFC 23/37 (ZMTP 3.0/3.1).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::ZmtpSpec;
use crate::builders::WireContext;

/// Default zero-modifier `zmtp` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x7F, 0x03, 0x00, 0x4E, 0x55, 0x4C, 0x4C,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Unescapes a `.frasm` string modifier value.
fn dec(raw: &str) -> String {
    crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw))
}

/// Builds a `zmtp` wire payload from `spec` and `payload_bytes`.
pub fn build_zmtp_payload(
    _ctx: &WireContext<'_>,
    spec: &ZmtpSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == ZmtpSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let mut hdr = [0u8; 64];
    hdr[0] = spec.sigprefix.unwrap_or(0xFF);
    hdr[8] = 0x01;
    hdr[9] = spec.sigsuffix.unwrap_or(0x7F);
    hdr[10] = spec.major.unwrap_or(3);
    hdr[11] = spec.minor.unwrap_or(0);
    let mech = spec
        .mechanism
        .map(dec)
        .unwrap_or_else(|| String::from("NULL"));
    let mb = mech.as_bytes();
    let mn = mb.len().min(20);
    hdr[12..12 + mn].copy_from_slice(&mb[..mn]);
    hdr[32] = u8::from(spec.asserver.unwrap_or(false));

    let has_frame = spec.flags.is_some() || spec.data.is_some();
    let data = spec.data.as_deref().unwrap_or(&[]);
    let mut out =
        Vec::with_capacity(64 + if has_frame { 1 + data.len() } else { 0 } + payload_bytes.len());
    out.extend_from_slice(&hdr);
    if has_frame {
        out.push(spec.flags.unwrap_or(0) & 0x07);
        out.extend_from_slice(data);
    }
    out.extend_from_slice(payload_bytes);
    out
}
