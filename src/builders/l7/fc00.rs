//! cjdns CryptoAuth (fc00) Handshake (`fc00`) Layer 7 wire payload builder.
//!
//! Standard: cjdns CryptoAuth Wire Protocol.

use alloc::vec::Vec;

use crate::ast::Fc00Spec;
use crate::builders::WireContext;

/// Fixed 120-byte cjdns CryptoAuth handshake packet length.
pub(crate) const HANDSHAKE_LEN: usize = 120;

/// Copies up to `N` bytes from `src` into a zero-initialized fixed array.
fn copy_fixed<const N: usize>(src: Option<&[u8]>) -> [u8; N] {
    let mut buf = [0u8; N];
    if let Some(data) = src {
        let count = data.len().min(N);
        buf[..count].copy_from_slice(&data[..count]);
    }
    buf
}

/// Builds an `fc00` wire payload from `spec` and `payload_bytes`.
pub fn build_fc00_payload(
    _ctx: &WireContext<'_>,
    spec: &Fc00Spec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let sessstate = spec.sessstate.unwrap_or(0);
    let nonce = copy_fixed::<20>(spec.nonce.as_deref());
    let authchal = copy_fixed::<12>(spec.authchal.as_deref());
    let pubkey = copy_fixed::<32>(spec.pubkey.as_deref());
    let body = spec.body.as_deref().unwrap_or(&[]);

    let tail_len = body.len().max(52);
    let mut out = Vec::with_capacity(68 + tail_len + payload_bytes.len());
    out.extend_from_slice(&sessstate.to_be_bytes());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&authchal);
    out.extend_from_slice(&pubkey);
    out.extend_from_slice(body);
    if body.len() < 52 {
        out.resize(HANDSHAKE_LEN, 0);
    }
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
