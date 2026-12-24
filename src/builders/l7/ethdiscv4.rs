//! Ethereum Node Discovery v4 (discv4) (`ethdiscv4`) Layer 7 wire payload builder.
//!
//! Standard: Ethereum devp2p discv4 Spec (<https://github.com/ethereum/devp2p/blob/master/discv4.md>).

use alloc::vec::Vec;

use crate::ast::Ethdiscv4Spec;
use crate::builders::WireContext;

/// Default zero-modifier `ethdiscv4` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
    0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F,
    0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3A, 0x3B, 0x3C, 0x3D, 0x3E, 0x3F,
    0x40, 0x01, 0xC2, 0x04, 0x01,
];

/// Default 3-byte RLP payload (`[4, 1]`).
pub(crate) const DEFAULT_RLPDATA: &[u8] = &[0xC2, 0x04, 0x01];

/// Builds an `ethdiscv4` wire payload from `spec` and `payload_bytes`.
///
/// Note: `spec.version` has no header byte outside the RLP body in `DEFAULT_BODY` and is unused.
pub fn build_ethdiscv4_payload(
    _ctx: &WireContext<'_>,
    spec: &Ethdiscv4Spec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut hash = [0u8; 32];
    if let Some(src) = spec.dochash.as_deref() {
        let n = src.len().min(32);
        hash[..n].copy_from_slice(&src[..n]);
    } else if let Some(def_hash) = DEFAULT_BODY.get(0..32) {
        hash.copy_from_slice(def_hash);
    }

    let mut sig = [0u8; 65];
    if let Some(src) = spec.sig.as_deref() {
        let n = src.len().min(65);
        sig[..n].copy_from_slice(&src[..n]);
    } else if let Some(def_sig) = DEFAULT_BODY.get(32..97) {
        sig.copy_from_slice(def_sig);
    }

    let pktkind = spec.pktkind.unwrap_or(1);
    let rlpdata = spec.rlpdata.as_deref().unwrap_or(DEFAULT_RLPDATA);

    let mut out = Vec::with_capacity(98 + rlpdata.len() + payload_bytes.len());
    out.extend_from_slice(&hash);
    out.extend_from_slice(&sig);
    out.push(pktkind);
    out.extend_from_slice(rlpdata);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
