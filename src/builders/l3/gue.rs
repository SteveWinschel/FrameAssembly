//! Generic UDP Encapsulation (GUE) (`gue`) Layer 3 wire payload builder.
//!
//! Standard: draft-ietf-intarea-gue-09 (IANA UDP 6080).

use alloc::vec::Vec;

use crate::ast::GueSpec;
use crate::builders::WireContext;

/// Default zero-modifier `gue` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x04, 0x00, 0x00, 0x45, 0x00, 0x00, 0x1C, 0x00, 0x01, 0x00, 0x00, 0x40, 0x11, 0x66, 0xCE,
    0x0A, 0x00, 0x00, 0x01, 0x0A, 0x00, 0x00, 0x02, 0x04, 0xD2, 0x16, 0x2E, 0x00, 0x08, 0x00, 0x00,
];

/// Builds a `gue` wire payload from `spec` and `payload_bytes`.
pub fn build_gue_payload(_ctx: &WireContext<'_>, spec: &GueSpec, payload_bytes: &[u8]) -> Vec<u8> {
    let version = spec.version.unwrap_or(0) & 0x03;
    let ctrl = spec.ctrl.unwrap_or(false);
    let ext = spec.extdata.as_deref().unwrap_or(&[]);
    let hlen = spec
        .hlen
        .unwrap_or_else(|| u8::try_from(ext.len().div_ceil(4)).unwrap_or(0x1F))
        & 0x1F;
    let padded_ext_len = if ext.is_empty() {
        0
    } else {
        usize::from(hlen) * 4
    };
    let protoctype = spec.protoctype.unwrap_or(4);
    let gueflags = spec.gueflags.unwrap_or(0);
    let b0 = (version << 6) | (u8::from(ctrl) << 5) | hlen;
    let mut body = Vec::with_capacity(
        DEFAULT_BODY.len() + padded_ext_len.max(ext.len()) + payload_bytes.len(),
    );
    body.push(b0);
    body.push(protoctype);
    body.extend_from_slice(&gueflags.to_be_bytes());
    if !ext.is_empty() {
        body.extend_from_slice(ext);
        if ext.len() < padded_ext_len {
            body.resize(4 + padded_ext_len, 0);
        }
    }
    body.extend_from_slice(&DEFAULT_BODY[4..]);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
