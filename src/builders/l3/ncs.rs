//! Novell Cluster Services (`ncs`) Layer 3 wire payload builder.
//!
//! Standard: Novell Cluster Services Heartbeat (Wireshark packet-ncs.c, IP 224).

use alloc::vec::Vec;

use crate::ast::NcsSpec;
use crate::builders::WireContext;

/// Default zero-modifier `ncs` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
];

/// Builds a `ncs` wire payload from `spec` and `payload_bytes`.
pub fn build_ncs_payload(_ctx: &WireContext<'_>, spec: &NcsSpec, payload_bytes: &[u8]) -> Vec<u8> {
    let base = spec.rawbody.as_deref().unwrap_or(DEFAULT_BODY);
    let mut body = Vec::with_capacity(base.len() + payload_bytes.len());
    body.extend_from_slice(base);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
