//! OmniPeek / AiroPeek Remote 802.11 Capture (`peekremote`) Layer 7 wire payload builder.
//!
//! Standard: WildPackets/Savvius OmniPeek PeekRemote protocol (Wireshark packet-peekremote.c).

use alloc::vec::Vec;

use crate::ast::PeekremoteSpec;
use crate::builders::WireContext;

/// Default 24-byte IEEE 802.11 frame placeholder.
pub(crate) const DEFAULT_DATA: &[u8] = &[
    0x48, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x02, 0x00, 0x00, 0x00, 0x00, 0x01,
    0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
];

/// Builds a `peekremote` wire payload from `spec` and `payload_bytes`.
pub fn build_peekremote_payload(
    _ctx: &WireContext<'_>,
    spec: &PeekremoteSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let data = spec.data.as_deref().unwrap_or(DEFAULT_DATA);
    let data_len = data.len().min(u16::MAX as usize) as u16;
    let packetlen = u32::from(spec.packetlen.unwrap_or(data_len));
    let slicelen = u32::from(spec.slicelen.unwrap_or(data_len));
    let mut body = Vec::with_capacity(20 + data.len() + payload_bytes.len());
    body.push(spec.signaldbm.unwrap_or(0) as u8);
    body.push(spec.noisedbm.unwrap_or(0) as u8);
    body.extend_from_slice(&[0u8; 6]);
    body.extend_from_slice(&packetlen.to_be_bytes());
    body.extend_from_slice(&slicelen.to_be_bytes());
    body.push(spec.flags.unwrap_or(0));
    body.push(0x00);
    body.push(spec.channel.unwrap_or(0));
    body.push(0x00);
    body.extend_from_slice(data);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
