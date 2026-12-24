//! Cisco LLC-over-UDP Encapsulation (UDP 12000-12004) (`llcudp`) Layer 7 wire payload builder.
//!
//! Standard: Cisco Any/STUN/DLSw LLC-over-UDP (Wireshark llc.udp.port=12000-12004).

use alloc::vec::Vec;

use crate::ast::LlcudpSpec;
use crate::builders::WireContext;

/// Default zero-modifier `llcudp` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `llcudp` wire payload from `spec` and `payload_bytes`.
pub fn build_llcudp_payload(
    _ctx: &WireContext<'_>,
    spec: &LlcudpSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let dsap = spec.dsap.unwrap_or(0);
    let ssap = spec.ssap.unwrap_or(0);
    let ctrl = spec.ctrl.unwrap_or(3);
    let data = spec.llcdata.as_deref().unwrap_or(&DEFAULT_BODY[3..]);
    let mut body = Vec::with_capacity(3 + data.len() + payload_bytes.len());
    body.push(dsap);
    body.push(ssap);
    body.push(ctrl);
    body.extend_from_slice(data);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
