//! SPDY Framing Protocol (v3) (`spdy`) wire payload builder.
//!
//! Standard: Chromium SPDY Protocol Draft 3 (IANA TCP 6121).

use alloc::vec::Vec;

use crate::ast::SpdySpec;
use crate::builders::WireContext;

/// Default zero-modifier `spdy` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x80, 0x03, 0x00, 0x06, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x01,
];

/// Builds a `spdy` wire payload from `spec` and `payload_bytes`.
pub fn build_spdy_payload(
    _ctx: &WireContext<'_>,
    spec: &SpdySpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == SpdySpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let control = spec.control.unwrap_or(true);
    let flags = spec.flags.unwrap_or(0);
    let bodyhex = spec.bodyhex.as_deref().unwrap_or(&[]);
    let streamid = spec.streamid.unwrap_or(1) & 0x7FFF_FFFF;

    let mut out = Vec::with_capacity(24 + bodyhex.len() + payload_bytes.len());
    if control {
        let spdyver = spec.spdyver.unwrap_or(3) & 0x7FFF;
        let frametype = spec.frametype.unwrap_or(6);
        let mut body = Vec::with_capacity(12 + bodyhex.len());
        match frametype {
            6 => body.extend_from_slice(&spec.pingid.unwrap_or(1).to_be_bytes()),
            7 => {
                body.extend_from_slice(&spec.pingid.unwrap_or(1).to_be_bytes());
                body.extend_from_slice(&spec.statuscode.unwrap_or(0).to_be_bytes());
            }
            3 => {
                body.extend_from_slice(&streamid.to_be_bytes());
                body.extend_from_slice(&spec.statuscode.unwrap_or(0).to_be_bytes());
            }
            9 => {
                body.extend_from_slice(&streamid.to_be_bytes());
                body.extend_from_slice(&(spec.delta.unwrap_or(0) & 0x7FFF_FFFF).to_be_bytes());
            }
            1 => {
                body.extend_from_slice(&streamid.to_be_bytes());
                body.extend_from_slice(&(spec.associd.unwrap_or(0) & 0x7FFF_FFFF).to_be_bytes());
                body.push((spec.priority.unwrap_or(0) & 0x07) << 5);
                body.push(0);
                body.extend_from_slice(bodyhex);
            }
            2 | 8 => {
                body.extend_from_slice(&streamid.to_be_bytes());
                body.extend_from_slice(bodyhex);
            }
            4 if bodyhex.is_empty() => body.extend_from_slice(&0u32.to_be_bytes()),
            _ => body.extend_from_slice(bodyhex),
        }
        let len_bytes = (body.len() as u32).to_be_bytes();
        out.extend_from_slice(&(0x8000 | spdyver).to_be_bytes());
        out.extend_from_slice(&frametype.to_be_bytes());
        out.push(flags);
        out.extend_from_slice(&len_bytes[1..4]);
        out.extend_from_slice(&body);
    } else {
        let len_bytes = (bodyhex.len() as u32).to_be_bytes();
        out.extend_from_slice(&streamid.to_be_bytes());
        out.push(flags);
        out.extend_from_slice(&len_bytes[1..4]);
        out.extend_from_slice(bodyhex);
    }
    out.extend_from_slice(payload_bytes);
    out
}
