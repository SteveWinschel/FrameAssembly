//! Kismet Drone/Server Protocol (`kdsp`) Layer 7 wire payload builder.
//!
//! Standard: Kismet Drone/Server Binary Protocol (KDSP, TCP 2502).

use alloc::vec::Vec;

use crate::ast::KdspSpec;
use crate::builders::WireContext;

/// Builds a `kdsp` 12-byte wire header from `spec` and appends `payload_bytes`.
///
/// Note: sub-command body structs (`kdspver`, `serverver`, `hostname`, `strflags`, `message`,
/// `freq`, `signal`, `noise`, `channel`) are not present in `DEFAULT_BODY` and remain unused.
pub fn build_kdsp_payload(
    _ctx: &WireContext<'_>,
    spec: &KdspSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let command = spec.command.unwrap_or(0);
    let mut out = Vec::with_capacity(12 + payload_bytes.len());
    out.extend_from_slice(&0xDECA_FBADu32.to_be_bytes());
    out.extend_from_slice(&command.to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
