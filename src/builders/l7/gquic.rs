//! Google QUIC (gQUIC) (`gquic`) Layer 7 wire payload builder.
//!
//! Standard: Google gQUIC Q039-Q046 Wire Format (legacy pre-RFC-9000).

use alloc::vec::Vec;

use crate::ast::GquicSpec;
use crate::builders::WireContext;

/// Builds a `gquic` wire payload from `spec` and `payload_bytes`.
pub fn build_gquic_payload(
    _ctx: &WireContext<'_>,
    spec: &GquicSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut puflags = spec.puflags.unwrap_or(0x09) & 0x7F;
    if spec.reset.unwrap_or(false) {
        puflags |= 0x02;
    }
    let cid = spec.cid.unwrap_or(0x0102_0304_0506_0708);
    let ver_str = spec.version.unwrap_or("Q046");
    let pktnum = spec.pktnum.unwrap_or(1);
    let nonce = spec.nonce.as_deref().unwrap_or(&[]);
    let authhash = spec.authhash.as_deref().unwrap_or(&[]);

    let mut out = Vec::with_capacity(30 + nonce.len() + authhash.len() + payload_bytes.len());
    out.push(puflags);
    if (puflags & 0x08) != 0 {
        out.extend_from_slice(&cid.to_be_bytes());
    }
    if (puflags & 0x01) != 0 {
        let mut tag = *b"Q046";
        let vb = ver_str.as_bytes();
        if vb.len() == 4 {
            tag.copy_from_slice(vb);
        }
        out.extend_from_slice(&tag);
    }
    if !nonce.is_empty() {
        out.extend_from_slice(nonce);
    }
    out.extend_from_slice(&pktnum.to_le_bytes());
    if !authhash.is_empty() {
        out.extend_from_slice(authhash);
    } else {
        out.extend_from_slice(&[0u8; 13]);
    }
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
