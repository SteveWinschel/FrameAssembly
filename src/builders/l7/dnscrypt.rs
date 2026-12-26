//! DNSCrypt v2 Protocol (`dnscrypt`) Layer 7 wire payload builder.
//!
//! Standard: DNSCrypt v2 Specification (<https://dnscrypt.info/protocol/>).

use alloc::vec::Vec;

use crate::ast::DnscryptSpec;
use crate::builders::WireContext;

/// Default 8-byte DNSCrypt v2 client magic.
pub(crate) const DEFAULT_MAGIC: &[u8] = b"2.dnscry";

/// Default 32-byte ephemeral X25519 client public key placeholder.
pub(crate) const DEFAULT_CLIENTPK: &[u8] = &[
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
];

/// Default 12-byte client half-nonce.
pub(crate) const DEFAULT_NONCE: &[u8] = &[
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B,
];

/// Default 16-byte encrypted box placeholder.
pub(crate) const DEFAULT_BOX: &[u8] = &[0x00; 16];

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

/// Builds a `dnscrypt` wire payload from `spec` and `payload_bytes`.
pub fn build_dnscrypt_payload(
    _ctx: &WireContext<'_>,
    spec: &DnscryptSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let boxdata = spec.boxdata.as_deref().unwrap_or(DEFAULT_BOX);
    let has_cert_meta = spec.esversion.is_some() || spec.serialno.is_some();
    let mut out = Vec::with_capacity(
        52 + boxdata.len() + if has_cert_meta { 10 } else { 0 } + payload_bytes.len(),
    );
    push_padded::<8>(&mut out, spec.magic.as_deref().unwrap_or(DEFAULT_MAGIC));
    push_padded::<32>(
        &mut out,
        spec.clientpk.as_deref().unwrap_or(DEFAULT_CLIENTPK),
    );
    push_padded::<12>(&mut out, spec.nonce.as_deref().unwrap_or(DEFAULT_NONCE));
    out.extend_from_slice(boxdata);
    if has_cert_meta {
        out.extend_from_slice(b"DNC2");
        out.extend_from_slice(&spec.esversion.unwrap_or(1).to_be_bytes());
        out.extend_from_slice(&spec.serialno.unwrap_or(0).to_be_bytes());
    }
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
