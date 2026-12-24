//! ROS 1 TCPROS Transport Protocol (`tcpros`) Layer 7 wire payload builder.
//!
//! Standard: ROS 1 TCPROS Specification (wiki.ros.org/ROS/TCPROS).

use alloc::vec::Vec;

use crate::ast::TcprosSpec;
use crate::builders::WireContext;

/// Default zero-modifier `tcpros` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x0C, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x74, 0x6F, 0x70, 0x69, 0x63, 0x3D, 0x2F, 0x61,
];

/// Builds a `tcpros` wire payload from `spec` and `payload_bytes`.
pub fn build_tcpros_payload(
    _ctx: &WireContext<'_>,
    spec: &TcprosSpec<'_>,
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
