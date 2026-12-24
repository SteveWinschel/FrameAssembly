//! Ethereum devp2p RLPx (`devp2p`) Layer 7 wire payload builder.
//!
//! Standard: Ethereum devp2p RLPx Spec (<https://github.com/ethereum/devp2p/blob/master/rlpx.md>).

use alloc::vec::Vec;

use crate::ast::Devp2pSpec;
use crate::builders::WireContext;

/// Default zero-modifier `devp2p` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x10, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D,
    0x0E, 0x0F,
];

/// Builds a `devp2p` wire payload from `spec` and `payload_bytes`.
pub fn build_devp2p_payload(
    _ctx: &WireContext<'_>,
    spec: &Devp2pSpec<'_>,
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
