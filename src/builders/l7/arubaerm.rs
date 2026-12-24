//! Aruba Encapsulated Remote Mirroring (`arubaerm`) Layer 7 wire payload builder.
//!
//! Standard: Aruba ERM PCAP-Type-0 Mirroring (UDP 5555).

use alloc::vec::Vec;

use crate::ast::ArubaermSpec;
use crate::builders::WireContext;

/// Builds an `arubaerm` wire payload from `spec` and `payload_bytes`.
pub fn build_arubaerm_payload(
    _ctx: &WireContext<'_>,
    spec: &ArubaermSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let rawframe = spec.rawframe.as_deref().unwrap_or(&[]);
    let raw_len = u32::try_from(rawframe.len()).unwrap_or(u32::MAX);
    let tssec = spec.tssec.unwrap_or(1_700_000_000);
    let tsusec = spec.tsusec.unwrap_or(0);
    let incllen = spec.incllen.unwrap_or(raw_len);
    let origlen = spec.origlen.unwrap_or(incllen);

    let mut body = Vec::with_capacity(16 + rawframe.len() + payload_bytes.len());
    body.extend_from_slice(&tssec.to_be_bytes());
    body.extend_from_slice(&tsusec.to_be_bytes());
    body.extend_from_slice(&incllen.to_be_bytes());
    body.extend_from_slice(&origlen.to_be_bytes());
    body.extend_from_slice(rawframe);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
