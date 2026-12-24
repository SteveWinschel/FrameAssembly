//! Tailscale DERP (`derp`) wire payload builder.

use alloc::vec::Vec;

use crate::ast::DerpSpec;
use crate::builders::WireContext;

/// Canonical 8-byte DERP magic header (`DERP` + UTF-8 lock-key emoji).
pub(crate) const DERP_MAGIC: &[u8; 8] = b"DERP\xf0\x9f\x94\x91";
/// Default 32-byte server public key placeholder.
pub(crate) const DEFAULT_SERVER_KEY: [u8; 32] = [0x01; 32];

/// Builds a `derp` magic-framed packet or HTTP/1.1 `Upgrade: derp` handshake.
pub fn build_derp_payload(
    _ctx: &WireContext<'_>,
    spec: &DerpSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if spec.upgrade.unwrap_or(false) {
        let req = b"GET /derp HTTP/1.1\r\nHost: derp.example\r\nConnection: Upgrade\r\nUpgrade: derp\r\n\r\n";
        let mut out = Vec::with_capacity(req.len() + payload_bytes.len());
        out.extend_from_slice(req);
        out.extend_from_slice(payload_bytes);
        return out;
    }
    let frametype = spec.frametype.unwrap_or(1);
    let key = spec.serverkey.as_deref().unwrap_or(&DEFAULT_SERVER_KEY);
    let flen = u32::try_from(key.len()).unwrap_or(u32::MAX);
    let mut out = Vec::with_capacity(13 + key.len() + payload_bytes.len());
    out.extend_from_slice(DERP_MAGIC);
    out.push(frametype);
    out.extend_from_slice(&flen.to_be_bytes());
    out.extend_from_slice(key);
    out.extend_from_slice(payload_bytes);
    out
}
