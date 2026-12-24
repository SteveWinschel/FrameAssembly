//! RFC 8613 OSCORE over CoAP (`oscore`) wire payload builder.

use alloc::vec::Vec;

use crate::ast::OscoreSpec;
use crate::builders::WireContext;

/// Default 1-byte Partial IV.
pub(crate) const DEFAULT_PIV: &[u8] = &[0x01];
/// Default 1-byte Key ID.
pub(crate) const DEFAULT_KID: &[u8] = &[0x00];
/// Default 16-byte COSE_Encrypt0 ciphertext placeholder.
pub(crate) const DEFAULT_CIPHERTEXT: [u8; 16] = [0xAA; 16];

/// Builds an `oscore` CoAP POST carrying Option 9 (`OSCORE`).
pub fn build_oscore_payload(
    _ctx: &WireContext<'_>,
    spec: &OscoreSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let msgid = spec.msgid.unwrap_or(2);
    let piv = spec.piv.as_deref().unwrap_or(DEFAULT_PIV);
    let kid = spec.kid.as_deref().unwrap_or(DEFAULT_KID);
    let kidctx = spec.kidctx.as_deref();
    let ct = spec.ciphertext.as_deref().unwrap_or(&DEFAULT_CIPHERTEXT);
    let piv_len = piv.len().min(5);
    let h = u8::from(kidctx.is_some());
    let flags = (h << 4) | (1 << 3) | (piv_len as u8);
    let mut opt9 = Vec::with_capacity(1 + piv_len + kid.len() + kidctx.map_or(0, |c| 1 + c.len()));
    opt9.push(flags);
    opt9.extend_from_slice(&piv[..piv_len]);
    if let Some(ctx_bytes) = kidctx {
        opt9.push(ctx_bytes.len().min(255) as u8);
        opt9.extend_from_slice(&ctx_bytes[..ctx_bytes.len().min(255)]);
    }
    opt9.extend_from_slice(kid);

    let mut out = Vec::with_capacity(8 + opt9.len() + ct.len() + payload_bytes.len());
    out.extend_from_slice(&[0x40, 0x02]);
    out.extend_from_slice(&msgid.to_be_bytes());
    if opt9.len() < 13 {
        out.push(0x90 | (opt9.len() as u8));
    } else {
        out.push(0x9D);
        out.push((opt9.len() - 13).min(255) as u8);
    }
    out.extend_from_slice(&opt9);
    out.push(0xFF);
    out.extend_from_slice(ct);
    out.extend_from_slice(payload_bytes);
    out
}
