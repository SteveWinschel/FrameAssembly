//! TURN ChannelData Framing (RFC 8656) (`turnchannel`) Layer 7 wire payload builder.
//!
//! Standard: RFC 5766 / RFC 8656 Section 12.4 (TURN ChannelData).

use alloc::vec::Vec;

use crate::ast::TurnchannelSpec;
use crate::builders::WireContext;

/// Default zero-modifier `turnchannel` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[0x40, 0x00, 0x00, 0x04, 0x61, 0x62, 0x63, 0x64];

/// Default TURN channel number (`0x4000`).
const DEFAULT_CHANNEL: u16 = 0x4000;
/// Default TURN ChannelData relayed payload (`"abcd"`).
const DEFAULT_DATA: &[u8] = b"abcd";

/// Builds a `turnchannel` wire payload from `spec` and `payload_bytes`.
pub fn build_turnchannel_payload(
    _ctx: &WireContext<'_>,
    spec: &TurnchannelSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == TurnchannelSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let channel = spec.channel.unwrap_or(DEFAULT_CHANNEL);
    let data = spec.data.as_deref().unwrap_or(DEFAULT_DATA);
    let length = spec
        .length
        .unwrap_or_else(|| u16::try_from(data.len()).unwrap_or(u16::MAX));

    let mut out = Vec::with_capacity(4 + data.len() + payload_bytes.len());
    out.extend_from_slice(&channel.to_be_bytes());
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(data);
    out.extend_from_slice(payload_bytes);
    out
}
