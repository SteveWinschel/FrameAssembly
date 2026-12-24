//! Ubiquiti Discovery Protocol (UBDP) (`ubdp`) Layer 7 wire payload builder.
//!
//! Standard: Ubiquiti Discovery Protocol v1/v2 (UDP 10001).

use alloc::vec::Vec;

use crate::ast::UbdpSpec;
use crate::builders::WireContext;

/// Default zero-modifier `ubdp` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[0x01, 0x00, 0x00, 0x00];

/// Builds a `ubdp` wire payload from `spec` and `payload_bytes`.
pub fn build_ubdp_payload(
    _ctx: &WireContext<'_>,
    spec: &UbdpSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == UbdpSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let data = spec.data.as_deref().unwrap_or(&[]);
    let size = spec
        .size
        .unwrap_or_else(|| u16::try_from(data.len()).unwrap_or(u16::MAX));
    let mut out = Vec::with_capacity(4 + data.len() + payload_bytes.len());
    out.push(spec.version.unwrap_or(1));
    out.push(spec.command.unwrap_or(0));
    out.extend_from_slice(&size.to_be_bytes());
    out.extend_from_slice(data);
    out.extend_from_slice(payload_bytes);
    out
}
