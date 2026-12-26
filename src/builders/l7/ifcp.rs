//! Internet Fibre Channel Protocol (iFCP) (`ifcp`) Layer 7 wire payload builder.
//!
//! Standard: RFC 4172 (TCP port 3420).

use alloc::vec::Vec;

use crate::ast::IfcpSpec;
use crate::builders::WireContext;

/// Default zero-modifier `ifcp` 64-byte wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x02, 0x01, 0xFD, 0xFE, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0xFF, 0xEF,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x2E, 0x2E, 0x2E, 0x2E,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x41, 0x41, 0x41, 0x41,
];

/// Default FC Start-of-Frame word (`0x2E2E2E2E`).
pub(crate) const DEFAULT_SOF: u32 = 0x2E2E_2E2E;

/// Default FC End-of-Frame word (`0x41414141`).
pub(crate) const DEFAULT_EOF: u32 = 0x4141_4141;

/// Builds an `ifcp` wire payload from `spec` and `payload_bytes`.
pub fn build_ifcp_payload(
    _ctx: &WireContext<'_>,
    spec: &IfcpSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    out.extend_from_slice(DEFAULT_BODY);
    if let Some(sof) = spec.sof {
        out[28..32].copy_from_slice(&sof.to_be_bytes());
    }
    if let Some(eof) = spec.eof {
        out[60..64].copy_from_slice(&eof.to_be_bytes());
    }
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
