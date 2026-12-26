//! Armagetron Advanced Game Protocol (`armagetronad`) Layer 7 wire payload builder.
//!
//! Standard: Armagetron Advanced Network Protocol (UDP 4533-4534).

use alloc::vec::Vec;

use crate::ast::ArmagetronadSpec;
use crate::builders::WireContext;

/// Builds an `armagetronad` wire payload from `spec` and `payload_bytes`.
///
/// When `datalen` is omitted, `data` is rounded up to a 16-bit word count and zero-padded to an
/// even byte length if needed so the trailing 2-byte `senderid` aligns per `packet-armagetronad.c`.
pub fn build_armagetronad_payload(
    _ctx: &WireContext<'_>,
    spec: &ArmagetronadSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let data = spec.data.as_deref().unwrap_or(&[]);
    let pad = usize::from(spec.datalen.is_none() && (data.len() % 2 == 1));
    let datalen = spec
        .datalen
        .unwrap_or_else(|| u16::try_from(data.len().div_ceil(2)).unwrap_or(u16::MAX));
    let mut body = Vec::with_capacity(8 + data.len() + pad + payload_bytes.len());
    body.extend_from_slice(&spec.descid.unwrap_or(1).to_be_bytes());
    body.extend_from_slice(&spec.msgid.unwrap_or(0).to_be_bytes());
    body.extend_from_slice(&datalen.to_be_bytes());
    body.extend_from_slice(data);
    if pad != 0 {
        body.push(0x00);
    }
    body.extend_from_slice(&spec.senderid.unwrap_or(0).to_be_bytes());
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
