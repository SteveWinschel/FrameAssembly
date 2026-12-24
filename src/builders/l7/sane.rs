//! Scanner Access Now Easy (SANE Network) (`sane`) wire payload builder.
//!
//! Standard: SANE Network Protocol (saned, IANA TCP 6566).

use alloc::vec::Vec;

use crate::ast::SaneSpec;
use crate::builders::WireContext;

/// Default zero-modifier `sane` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x05, 0x75, 0x73, 0x65, 0x72,
    0x00,
];

/// Encodes a SANE length-prefixed NUL-terminated string.
fn push_sane_str(out: &mut Vec<u8>, s: &str) {
    if s.is_empty() {
        out.extend_from_slice(&0u32.to_be_bytes());
    } else {
        out.extend_from_slice(&((s.len() + 1) as u32).to_be_bytes());
        out.extend_from_slice(s.as_bytes());
        out.push(0);
    }
}

/// Builds a `sane` wire payload from `spec` and `payload_bytes`.
pub fn build_sane_payload(
    _ctx: &WireContext<'_>,
    spec: &SaneSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == SaneSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let opcode = spec.opcode.unwrap_or(0);
    let bodyhex = spec.bodyhex.as_deref().unwrap_or(&[]);
    let mut out = Vec::with_capacity(32 + bodyhex.len() + payload_bytes.len());
    out.extend_from_slice(&opcode.to_be_bytes());
    match opcode {
        0 => {
            out.extend_from_slice(&spec.sanever.unwrap_or(16_777_219).to_be_bytes());
            push_sane_str(&mut out, spec.user.unwrap_or("user"));
        }
        2 => {
            push_sane_str(&mut out, spec.device.unwrap_or(""));
        }
        3 | 4 | 6 | 7 | 8 => {
            out.extend_from_slice(&spec.handle.unwrap_or(0).to_be_bytes());
        }
        5 => {
            out.extend_from_slice(&spec.handle.unwrap_or(0).to_be_bytes());
            out.extend_from_slice(&spec.option.unwrap_or(0).to_be_bytes());
            out.extend_from_slice(&spec.action.unwrap_or(0).to_be_bytes());
            out.extend_from_slice(&spec.status.unwrap_or(0).to_be_bytes());
        }
        9 => {
            push_sane_str(&mut out, spec.resource.unwrap_or(""));
        }
        _ => {
            out.extend_from_slice(&spec.status.unwrap_or(0).to_be_bytes());
        }
    }
    out.extend_from_slice(bodyhex);
    out.extend_from_slice(payload_bytes);
    out
}
