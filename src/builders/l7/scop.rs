//! ZigBee Smart Energy / SCoP Transport (`scop`) Layer 7 wire payload builder.
//!
//! Standard: ZigBee SCoP (Smart Control Protocol, UDP/TCP 17755-17756, Wireshark packet-scop.c).

use alloc::vec::Vec;

use crate::ast::ScopSpec;
use crate::builders::WireContext;

/// Default zero-modifier `scop` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] =
    &[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];

/// Builds a `scop` wire payload from `spec` and `payload_bytes`.
pub fn build_scop_payload(
    _ctx: &WireContext<'_>,
    spec: &ScopSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == ScopSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let mut out = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    out.push(spec.xport.unwrap_or(1));
    out.push(spec.version.unwrap_or(0));
    out.extend_from_slice(&spec.length.unwrap_or(1).to_be_bytes());
    out.extend_from_slice(&spec.service.unwrap_or(0).to_be_bytes());
    out.push(spec.r#type.unwrap_or(0));
    out.push(spec.status.unwrap_or(0));
    out.extend_from_slice(&[0u8; 2]);
    out.extend_from_slice(payload_bytes);
    out
}
