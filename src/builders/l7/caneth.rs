//! Controller Area Network over Ethernet (`caneth`) Layer 7 wire payload builder.
//!
//! Standard: CANETH / ISO 11898 CAN-over-UDP Tunnel (UDP 11898).

use alloc::vec::Vec;

use crate::ast::CanethSpec;
use crate::builders::WireContext;

/// Builds a `caneth` wire payload from `spec` and `payload_bytes`.
pub fn build_caneth_payload(
    _ctx: &WireContext<'_>,
    spec: &CanethSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut magic = [0u8; 8];
    let mb = spec.magic.unwrap_or("ISO11898").as_bytes();
    let mlen = mb.len().min(8);
    if let Some(src) = mb.get(..mlen)
        && let Some(dst) = magic.get_mut(..mlen)
    {
        dst.copy_from_slice(src);
    }
    let data = spec.data.as_deref().unwrap_or(&[]);
    let mut out = Vec::with_capacity(12 + data.len() + payload_bytes.len());
    out.extend_from_slice(&magic);
    out.push(spec.version.unwrap_or(1));
    out.push(spec.frames.unwrap_or(0));
    out.extend_from_slice(&spec.options.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(data);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
