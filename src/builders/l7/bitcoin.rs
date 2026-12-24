//! Bitcoin P2P Network Protocol (`bitcoin`) Layer 7 wire payload builder.
//!
//! Standard: Bitcoin Core P2P Protocol (TCP 8333 mainnet).

use alloc::vec::Vec;

use crate::ast::BitcoinSpec;
use crate::builders::WireContext;

/// Double-SHA-256 empty-payload checksum (`SHA256(SHA256(""))[0..4]`).
const EMPTY_CHECKSUM: u32 = 0x5DF6_E0E2;

/// Builds a `bitcoin` wire payload from `spec` and `payload_bytes`.
pub fn build_bitcoin_payload(
    _ctx: &WireContext<'_>,
    spec: &BitcoinSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let magic = spec.magic.unwrap_or(0xF9BE_B4D9);
    let mut cmd_buf = [0u8; 12];
    let cb = spec.cmd.unwrap_or("verack").as_bytes();
    let clen = cb.len().min(12);
    cmd_buf[..clen].copy_from_slice(&cb[..clen]);
    let body = spec.body.as_deref().unwrap_or(&[]);
    let length = spec
        .length
        .unwrap_or_else(|| u32::try_from(body.len()).unwrap_or(u32::MAX));
    let checksum = spec
        .checksum
        .unwrap_or(if body.is_empty() { EMPTY_CHECKSUM } else { 0 });

    let mut out = Vec::with_capacity(24 + body.len() + payload_bytes.len());
    out.extend_from_slice(&magic.to_be_bytes());
    out.extend_from_slice(&cmd_buf);
    out.extend_from_slice(&length.to_le_bytes());
    out.extend_from_slice(&checksum.to_be_bytes());
    out.extend_from_slice(body);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
