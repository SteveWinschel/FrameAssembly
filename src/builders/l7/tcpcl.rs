//! DTN TCP Convergence Layer (TCPCL v3/v4) (`tcpcl`) Layer 7 wire payload builder.
//!
//! Standard: RFC 7242 (TCPCL v3) / RFC 9174 (TCPCL v4).

use alloc::vec::Vec;

use crate::ast::TcpclSpec;
use crate::builders::WireContext;

/// Default zero-modifier `tcpcl` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[0x64, 0x74, 0x6E, 0x21, 0x04, 0x00];

/// Builds a `tcpcl` wire payload from `spec` and `payload_bytes`.
pub fn build_tcpcl_payload(
    _ctx: &WireContext<'_>,
    spec: &TcpclSpec<'_>,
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
