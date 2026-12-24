//! RFC 9528 EDHOC over CoAP (`edhoc`) wire payload builder.

use alloc::vec::Vec;

use crate::ast::EdhocSpec;
use crate::builders::WireContext;

/// Default 32-byte ephemeral public key `G_X` verified in `sharkd 4.6.10`.
pub(crate) const DEFAULT_GX: [u8; 32] = [
    0x74, 0x1A, 0x13, 0xD7, 0xBA, 0x04, 0x8F, 0xBB, 0x61, 0x5E, 0x94, 0x38, 0x6A, 0xA3, 0xB6, 0x1B,
    0xEA, 0x5B, 0x3D, 0x8F, 0x65, 0xF3, 0x26, 0x20, 0xB7, 0x49, 0xBE, 0xE8, 0xD2, 0x78, 0xEF, 0xA9,
];

/// Appends a CBOR unsigned integer (`0..=255`).
fn push_cbor_uint(out: &mut Vec<u8>, v: u8) {
    if v < 24 {
        out.push(v);
    } else {
        out.push(0x18);
        out.push(v);
    }
}

/// Builds an `edhoc` message_1 wrapped in CoAP POST `/.well-known/edhoc` (`Content-Format: 64`).
pub fn build_edhoc_payload(
    _ctx: &WireContext<'_>,
    spec: &EdhocSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let msgid = spec.msgid.unwrap_or(1);
    let method = spec.method.unwrap_or(3);
    let suite = spec.suite.unwrap_or(6);
    let gx = spec.gx.as_deref().unwrap_or(&DEFAULT_GX);
    let cid = spec.cid.unwrap_or(14);
    let mut edhoc = Vec::with_capacity(4 + gx.len() + 3);
    if spec.prependtrue.unwrap_or(false) {
        edhoc.push(0xF5);
    }
    push_cbor_uint(&mut edhoc, method);
    push_cbor_uint(&mut edhoc, suite);
    if gx.len() < 24 {
        edhoc.push(0x40 | (gx.len() as u8));
    } else {
        edhoc.push(0x58);
        edhoc.push(gx.len().min(255) as u8);
    }
    edhoc.extend_from_slice(&gx[..gx.len().min(255)]);
    push_cbor_uint(&mut edhoc, cid);

    let mut out = Vec::with_capacity(28 + edhoc.len() + payload_bytes.len());
    out.extend_from_slice(&[0x40, 0x02]); // Ver=1 CON POST
    out.extend_from_slice(&msgid.to_be_bytes());
    out.push(0xBB); // Option 11 (Uri-Path), len 11
    out.extend_from_slice(b".well-known");
    out.push(0x05); // Delta 0 (Uri-Path), len 5
    out.extend_from_slice(b"edhoc");
    out.extend_from_slice(&[0x11, 64, 0xFF]); // Delta 1 (Content-Format=64), payload marker
    out.extend_from_slice(&edhoc);
    out.extend_from_slice(payload_bytes);
    out
}
