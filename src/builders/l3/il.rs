//! Plan 9 IL Transport Protocol (`il`) Layer 3 wire payload builder.
//!
//! Standard: Presotto & Winterbottom, Plan 9 IL (IANA 40).

use alloc::vec::Vec;

use crate::ast::IlSpec;
use crate::builders::WireContext;

/// Default zero-modifier `il` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
];

/// Builds a `il` wire payload from `spec` and `payload_bytes`.
pub fn build_il_payload(_ctx: &WireContext<'_>, spec: &IlSpec, payload_bytes: &[u8]) -> Vec<u8> {
    let extra = if spec.ilack.is_some() { 4 } else { 0 };
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + extra + payload_bytes.len());
    body.extend_from_slice(DEFAULT_BODY);
    if let Some(v) = spec.checksum {
        body[0..2].copy_from_slice(&v.to_be_bytes());
    }
    if let Some(v) = spec.iltype {
        body[2] = v;
    }
    if let Some(v) = spec.special {
        body[3] = v;
    }
    if let Some(v) = spec.ilsrc {
        body[4..6].copy_from_slice(&v.to_be_bytes());
    }
    if let Some(v) = spec.ildst {
        body[6..8].copy_from_slice(&v.to_be_bytes());
    }
    if let Some(v) = spec.ilid {
        body[8..12].copy_from_slice(&v.to_be_bytes());
    }
    if let Some(v) = spec.ilack {
        body.extend_from_slice(&v.to_be_bytes());
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
