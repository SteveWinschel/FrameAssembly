//! Corosync Totemnet Cluster Transport (`corosync`) Layer 7 wire payload builder.
//!
//! Standard: Corosync Totemnet Security Header Protocol (UDP 5404-5405).

use alloc::vec::Vec;

use crate::ast::CorosyncSpec;
use crate::builders::WireContext;

/// Default 20-byte zero security header digest.
pub(crate) const DEFAULT_DIGEST: &[u8] = &[0x00; 20];

/// Default 16-byte zero cryptographic salt.
pub(crate) const DEFAULT_SALT: &[u8] = &[0x00; 16];

/// Copies `src` into a zero-padded fixed-size buffer and appends it to `out`.
fn push_padded<const N: usize>(out: &mut Vec<u8>, src: &[u8]) {
    let mut buf = [0u8; N];
    let len = src.len().min(N);
    if let Some(s) = src.get(..len)
        && let Some(d) = buf.get_mut(..len)
    {
        d.copy_from_slice(s);
    }
    out.extend_from_slice(&buf);
}

/// Builds a `corosync` wire payload from `spec` and `payload_bytes`.
pub fn build_corosync_payload(
    _ctx: &WireContext<'_>,
    spec: &CorosyncSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let body_bytes = spec.body.as_deref().unwrap_or(&[]);
    let mut out = Vec::with_capacity(38 + body_bytes.len() + payload_bytes.len());
    push_padded::<20>(
        &mut out,
        spec.hashdigest.as_deref().unwrap_or(DEFAULT_DIGEST),
    );
    push_padded::<16>(&mut out, spec.salt.as_deref().unwrap_or(DEFAULT_SALT));
    out.push(spec.cryptotype.unwrap_or(1));
    out.push(spec.cryptokey.unwrap_or(0));
    out.extend_from_slice(body_bytes);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
