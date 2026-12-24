//! Asynchronous Layered Coding (LCT/ALC) (`alc`) Layer 7 wire payload builder.
//!
//! Standard: RFC 5775 ALC / RFC 5651 LCT Multicast Transport.

use alloc::vec::Vec;

use crate::ast::AlcSpec;
use crate::builders::WireContext;

/// Builds an `alc` wire payload from `spec` and `payload_bytes`.
pub fn build_alc_payload(_ctx: &WireContext<'_>, spec: &AlcSpec, payload_bytes: &[u8]) -> Vec<u8> {
    let ver = spec.version.unwrap_or(1) & 0x0F;
    let psi = spec.psi.unwrap_or(2) & 0x03;
    let hdrlen = spec.hdrlen.unwrap_or(4);
    let codepoint = spec.codepoint.unwrap_or(1);
    let cci = spec.cci.unwrap_or(0);
    let tsi = spec.tsi.unwrap_or(1);
    let toi = spec.toi.unwrap_or(1);
    let body = spec.body.as_deref().unwrap_or(&[]);

    let mut out = Vec::with_capacity(16 + body.len() + payload_bytes.len());
    out.push(ver << 4);
    out.push(psi << 4);
    out.push(hdrlen);
    out.push(codepoint);
    out.extend_from_slice(&cci.to_be_bytes());
    out.extend_from_slice(&tsi.to_be_bytes());
    out.extend_from_slice(&toi.to_be_bytes());
    out.extend_from_slice(body);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
