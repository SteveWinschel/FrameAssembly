//! Redback Lawful Intercept (`redbackli`) Layer 7 wire payload builder.
//!
//! Standard: Redback/Ericsson SmartEdge Lawful Intercept AVP header (Wireshark packet-redbackli.c).

use alloc::vec::Vec;

use crate::ast::RedbackliSpec;
use crate::builders::WireContext;

/// Default encapsulated IPv4/UDP packet placeholder.
pub(crate) const DEFAULT_DATA: &[u8] = &[
    0x45, 0x00, 0x00, 0x1C, 0x00, 0x01, 0x00, 0x00, 0x40, 0x11, 0xF9, 0x74, 0x0A, 0x00, 0x00, 0x01,
    0x0A, 0x00, 0x00, 0x02, 0x10, 0x00, 0x10, 0x01, 0x00, 0x08, 0x00, 0x00,
];

/// Builds a `redbackli` wire payload from `spec` and `payload_bytes`.
pub fn build_redbackli_payload(
    _ctx: &WireContext<'_>,
    spec: &RedbackliSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let data = spec.data.as_deref().unwrap_or(DEFAULT_DATA);
    let has_ext =
        spec.seqno.is_some() || spec.liid.is_some() || spec.sessid.is_some() || spec.dir.is_some();
    let avplen = spec.avplen.unwrap_or(if has_ext { 13 } else { 0 });
    let mut body =
        Vec::with_capacity(4 + if has_ext { 12 } else { 0 } + data.len() + payload_bytes.len());
    body.push(spec.avptype.unwrap_or(1));
    body.push(avplen);
    if has_ext {
        body.push(spec.dir.unwrap_or(0));
        body.push(0x00);
        body.extend_from_slice(&spec.seqno.unwrap_or(0).to_be_bytes());
        body.extend_from_slice(&spec.liid.unwrap_or(0).to_be_bytes());
        body.extend_from_slice(&spec.sessid.unwrap_or(0).to_be_bytes());
    } else {
        body.extend_from_slice(&[0x00, 0x00]);
    }
    body.extend_from_slice(data);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
