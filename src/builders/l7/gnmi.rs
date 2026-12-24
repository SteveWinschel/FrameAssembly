//! gNMI (gRPC Network Management Interface) (`gnmi`) Layer 7 wire payload builder.
//!
//! Standard: OpenConfig gNMI Spec v0.10 (<https://github.com/openconfig/reference/blob/master/rpc/gnmi/gnmi-specification.md>).

use alloc::vec::Vec;

use crate::ast::GnmiSpec;
use crate::builders::WireContext;

/// Default zero-modifier `gnmi` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x50, 0x52, 0x49, 0x20, 0x2A, 0x20, 0x48, 0x54, 0x54, 0x50, 0x2F, 0x32, 0x2E, 0x30, 0x0D, 0x0A,
    0x0D, 0x0A, 0x53, 0x4D, 0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00,
    0x00,
];

/// Builds a `gnmi` wire payload from `spec` and `payload_bytes`.
pub fn build_gnmi_payload(
    _ctx: &WireContext<'_>,
    spec: &GnmiSpec<'_>,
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
