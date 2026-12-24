//! Slack Nebula Overlay Protocol (`nebula`) Layer 7 wire payload builder.
//!
//! Standard: Slack Nebula Open-Source Spec (<https://github.com/slackhq/nebula/blob/master/header/header.go>).

use alloc::vec::Vec;

use crate::ast::NebulaSpec;
use crate::builders::WireContext;

/// Default zero-modifier `nebula` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x11, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
    0x00, 0x00, 0x00, 0x00,
];

/// Default Nebula encrypted/handshake body (4 zero bytes).
const DEFAULT_DATA: &[u8] = &[0u8; 4];

/// Builds a `nebula` wire payload from `spec` and `payload_bytes`.
pub fn build_nebula_payload(
    _ctx: &WireContext<'_>,
    spec: &NebulaSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == NebulaSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let nebver = spec.nebver.unwrap_or(1) & 0x0F;
    let msgtype = spec.msgtype.unwrap_or(1) & 0x0F;
    let body = spec.body.as_deref().unwrap_or(DEFAULT_DATA);
    let mut out = Vec::with_capacity(16 + body.len() + payload_bytes.len());
    out.push((nebver << 4) | msgtype);
    out.push(spec.subtype.unwrap_or(0));
    out.extend_from_slice(&[0x00, 0x00]);
    out.extend_from_slice(&spec.remoteidx.unwrap_or(1).to_be_bytes());
    out.extend_from_slice(&spec.msgcounter.unwrap_or(1).to_be_bytes());
    out.extend_from_slice(body);
    out.extend_from_slice(payload_bytes);
    out
}
