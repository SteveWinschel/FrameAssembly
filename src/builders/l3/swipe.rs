//! swIPe IP Security Protocol (`swipe`) Layer 3 wire payload builder.
//!
//! Standard: Ioannidis & Blaze (swIPe, Columbia 1993) / IANA 53.

use alloc::vec::Vec;

use crate::ast::SwipeSpec;
use crate::builders::WireContext;

/// Default zero-modifier `swipe` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x02, 0x60, 0x00, 0x00, 0x00, 0x00, 0x00, 0x3B, 0x40, 0xFD, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0xFD, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
];

/// Builds a `swipe` wire payload from `spec` and `payload_bytes`.
pub fn build_swipe_payload(
    _ctx: &WireContext<'_>,
    spec: &SwipeSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let has_ext = spec.policyid.is_some() || spec.pktseq.is_some() || spec.auth.is_some();
    if !has_ext {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        if let Some(v) = spec.ptype {
            body[0] = v;
        }
        if let Some(v) = spec.hdrlen {
            body[1] = v;
        }
        if !payload_bytes.is_empty() {
            body.extend_from_slice(payload_bytes);
        }
        return body;
    }
    let auth = spec.auth.as_deref().unwrap_or(&[]);
    let hdrlen = spec
        .hdrlen
        .unwrap_or_else(|| u8::try_from(10usize.saturating_add(auth.len())).unwrap_or(u8::MAX));
    let mut body =
        Vec::with_capacity(10 + auth.len() + (DEFAULT_BODY.len() - 2) + payload_bytes.len());
    body.push(spec.ptype.unwrap_or(DEFAULT_BODY[0]));
    body.push(hdrlen);
    body.extend_from_slice(&spec.policyid.unwrap_or(0).to_be_bytes());
    body.extend_from_slice(&spec.pktseq.unwrap_or(0).to_be_bytes());
    body.extend_from_slice(auth);
    body.extend_from_slice(&DEFAULT_BODY[2..]);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
