//! Tailscale Magicsock Disco Protocol (`tsdisco`) Layer 7 wire payload builder.
//!
//! Standard: Tailscale Open-Source disco/disco.go (<https://github.com/tailscale/tailscale/blob/main/disco/disco.go>).

use alloc::vec::Vec;

use crate::ast::TsdiscoSpec;
use crate::builders::WireContext;

/// Default zero-modifier `tsdisco` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x54, 0x53, 0xF0, 0x9F, 0x92, 0xAC, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09,
    0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19,
    0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09,
    0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x01, 0x00,
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B,
];

/// Copies up to `N` bytes from `src` (or `default` when `None`), zero-padding shorter slices.
fn fixed<const N: usize>(src: Option<&[u8]>, default: &[u8; N]) -> [u8; N] {
    let mut out = *default;
    if let Some(b) = src {
        out = [0u8; N];
        let n = b.len().min(N);
        out[..n].copy_from_slice(&b[..n]);
    }
    out
}

/// Builds a `tsdisco` wire payload from `spec` and `payload_bytes`.
pub fn build_tsdisco_payload(
    _ctx: &WireContext<'_>,
    spec: &TsdiscoSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == TsdiscoSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let def_magic = [0x54, 0x53, 0xF0, 0x9F, 0x92, 0xAC];
    let mut def_key = [0u8; 32];
    for (i, slot) in def_key.iter_mut().enumerate() {
        *slot = i as u8;
    }
    let mut def_nonce = [0u8; 24];
    for (i, slot) in def_nonce.iter_mut().enumerate() {
        *slot = i as u8;
    }
    let mut def_txid = [0u8; 12];
    for (i, slot) in def_txid.iter_mut().enumerate() {
        *slot = i as u8;
    }

    let body = spec.body.as_deref().unwrap_or(&[]);
    let mut out = Vec::with_capacity(76 + body.len() + payload_bytes.len());
    out.extend_from_slice(&fixed(spec.magic.as_deref(), &def_magic));
    out.extend_from_slice(&fixed(spec.senderkey.as_deref(), &def_key));
    out.extend_from_slice(&fixed(spec.nonce.as_deref(), &def_nonce));
    out.push(spec.msgtype.unwrap_or(1));
    out.push(spec.msgver.unwrap_or(0));
    out.extend_from_slice(&fixed(spec.txid.as_deref(), &def_txid));
    out.extend_from_slice(body);
    out.extend_from_slice(payload_bytes);
    out
}
