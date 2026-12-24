//! OmniPeek / AiroPeek Remote 802.11 Capture (`peekremote`) Layer 7 wire payload builder.
//!
//! Standard: WildPackets/Savvius OmniPeek PeekRemote protocol (Wireshark packet-peekremote.c).

use alloc::vec::Vec;

use crate::ast::PeekremoteSpec;
use crate::builders::WireContext;

/// Default zero-modifier `peekremote` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x18, 0x00, 0x00, 0x00, 0x18,
    0x00, 0x00, 0x00, 0x00, 0x48, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x02, 0x00,
    0x00, 0x00, 0x00, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
];

/// Builds a `peekremote` wire payload from `spec` and `payload_bytes`.
pub fn build_peekremote_payload(
    _ctx: &WireContext<'_>,
    spec: &PeekremoteSpec,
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
