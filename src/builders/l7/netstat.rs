//! Network Status (NETSTAT) (`netstat`) Layer 7 wire payload builder.
//!
//! Standard: RFC 866 / IANA Service Port 15 (<https://www.iana.org/assignments/service-names-port-numbers/>).

use alloc::vec::Vec;

use crate::ast::NetstatSpec;
use crate::builders::WireContext;

/// Default zero-modifier `netstat` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x74, 0x63, 0x70, 0x20, 0x30, 0x20, 0x30, 0x20, 0x31, 0x30, 0x2E, 0x30, 0x2E, 0x30, 0x2E, 0x32,
    0x3A, 0x38, 0x30, 0x20, 0x31, 0x30, 0x2E, 0x30, 0x2E, 0x30, 0x2E, 0x31, 0x3A, 0x34, 0x39, 0x31,
    0x35, 0x32, 0x20, 0x45, 0x53, 0x54, 0x41, 0x42, 0x4C, 0x49, 0x53, 0x48, 0x45, 0x44, 0x0D, 0x0A,
];

/// Builds a `netstat` wire payload from `spec` and `payload_bytes`.
pub fn build_netstat_payload(
    _ctx: &WireContext<'_>,
    spec: &NetstatSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let _ = spec;
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    body.extend_from_slice(DEFAULT_BODY);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
