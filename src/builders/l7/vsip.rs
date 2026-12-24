//! Video Services over IP (VSIP) (`vsip`) Layer 7 wire payload builder.
//!
//! Standard: Verint/VSIP Video Surveillance Protocol (Wireshark packet-vsip.c).

use alloc::vec::Vec;

use crate::ast::VsipSpec;
use crate::builders::WireContext;

/// Default zero-modifier `vsip` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x01, 0x00, 0x00, 0x01, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Default VSIP command payload bytes (8 zero bytes).
const DEFAULT_DATA: &[u8] = &[0u8; 8];

/// Builds a `vsip` wire payload from `spec` and `payload_bytes`.
pub fn build_vsip_payload(
    _ctx: &WireContext<'_>,
    spec: &VsipSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == VsipSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let data = spec.data.as_deref().unwrap_or(DEFAULT_DATA);
    let msglen = spec
        .msglen
        .unwrap_or_else(|| u16::try_from(data.len()).unwrap_or(u16::MAX));
    let mut out = Vec::with_capacity(6 + data.len() + payload_bytes.len());
    out.push(spec.version.unwrap_or(1));
    out.push(spec.flags.unwrap_or(0));
    out.extend_from_slice(&spec.msgtype.unwrap_or(1).to_be_bytes());
    out.extend_from_slice(&msglen.to_be_bytes());
    out.extend_from_slice(data);
    out.extend_from_slice(payload_bytes);
    out
}
