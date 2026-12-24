//! Monero Levin P2P Protocol (`monero`) Layer 7 wire payload builder.
//!
//! Standard: Monero P2P Levin Bucket Header Specification (TCP 18080).

use alloc::vec::Vec;

use crate::ast::MoneroSpec;
use crate::builders::WireContext;

/// Default zero-modifier `monero` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x01, 0x21, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x0A, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0xEF, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
    0x00, 0x01, 0x11, 0x01, 0x01, 0x01, 0x01, 0x02, 0x01, 0x01, 0x00,
];

/// Default 8-byte Monero mainnet Levin signature.
const DEFAULT_SIG: &[u8] = &[0x01, 0x21, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01];
/// Default Epee portable-storage body bytes.
const DEFAULT_DATA: &[u8] = &[0x01, 0x11, 0x01, 0x01, 0x01, 0x01, 0x02, 0x01, 0x01, 0x00];

/// Builds a `monero` wire payload from `spec` and `payload_bytes`.
pub fn build_monero_payload(
    _ctx: &WireContext<'_>,
    spec: &MoneroSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == MoneroSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let mut sig = [0u8; 8];
    let src_sig = spec.signature.as_deref().unwrap_or(DEFAULT_SIG);
    let sn = src_sig.len().min(8);
    sig[..sn].copy_from_slice(&src_sig[..sn]);
    let body = spec.body.as_deref().unwrap_or(DEFAULT_DATA);

    let mut out = Vec::with_capacity(33 + body.len() + payload_bytes.len());
    out.extend_from_slice(&sig);
    out.extend_from_slice(&(body.len() as u64).to_le_bytes());
    out.push(u8::from(spec.expectresp.unwrap_or(false)));
    out.extend_from_slice(&spec.command.unwrap_or(1007).to_le_bytes());
    out.extend_from_slice(&spec.retcode.unwrap_or(0).to_le_bytes());
    out.extend_from_slice(&spec.flags.unwrap_or(1).to_le_bytes());
    out.extend_from_slice(&spec.version.unwrap_or(1).to_le_bytes());
    out.extend_from_slice(body);
    out.extend_from_slice(payload_bytes);
    out
}
