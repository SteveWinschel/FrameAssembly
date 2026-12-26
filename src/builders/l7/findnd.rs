//! Find Identification of Network Devices (`findnd`) Layer 7 wire payload builder.
//!
//! Standard: FIND Device Identification Protocol (UDP 1001).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::FindndSpec;
use crate::builders::WireContext;

/// Default zero-modifier `findnd` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Appends an unescaped NUL-terminated ASCII/UTF-8 string field.
fn push_cstr(out: &mut Vec<u8>, raw: Option<&str>) {
    if let Some(text) = raw {
        let decoded = crate::parser::unescape_string(text).unwrap_or_else(|_| String::from(text));
        out.extend_from_slice(decoded.as_bytes());
    }
    out.push(0);
}

/// Builds a `findnd` wire payload from `spec` and `payload_bytes`.
pub fn build_findnd_payload(
    _ctx: &WireContext<'_>,
    spec: &FindndSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let opcode = spec.opcode.unwrap_or(1);
    let mfgcode = spec.mfgcode.unwrap_or(0);
    let mut hw = [0u8; 6];
    if let Some(src) = spec.targethw.as_deref() {
        let n = src.len().min(6);
        hw[..n].copy_from_slice(&src[..n]);
    }

    let mut out = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    out.push(opcode);
    out.push(0);
    out.extend_from_slice(&hw);
    out.extend_from_slice(&mfgcode.to_be_bytes());
    push_cstr(&mut out, spec.targettype);
    push_cstr(&mut out, spec.targetpos);
    push_cstr(&mut out, spec.literalname);
    if out.len() < DEFAULT_BODY.len() {
        out.resize(DEFAULT_BODY.len(), 0);
    }
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
