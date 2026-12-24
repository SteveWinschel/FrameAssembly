//! Cisco Web Cache Communication Protocol v2 (WCCP) (`wccp`) wire builder.
//!
//! Standard: draft-wilson-wrec-wccp-v2-01 (UDP 2048).

use crate::ast::WccpSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;
use core::net::IpAddr;

/// Default zero-modifier `wccp` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x00, 0x00, 0x0a, 0x02, 0x00, 0x00, 0x64, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x01, 0x00, 0x18, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x2c,
    0x0a, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x0c,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `wccp` wire payload from `spec` and `payload_bytes`.
pub fn build_wccp_payload(
    _ctx: &WireContext<'_>,
    spec: &WccpSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut body = Vec::with_capacity(108 + payload_bytes.len());
    body.extend_from_slice(DEFAULT_BODY);
    let mut msgtype = spec.msgtype.unwrap_or(10);
    if spec.hereiam == Some(true) {
        msgtype = 10;
    }
    if spec.iseeyou == Some(true) {
        msgtype = 11;
    }
    body[0..4].copy_from_slice(&msgtype.to_be_bytes());
    if let Some(ver) = spec.version {
        body[4..6].copy_from_slice(&ver.to_be_bytes());
    }
    if let Some(sec) = spec.secopt {
        body[12..16].copy_from_slice(&sec.to_be_bytes());
    }
    if let Some(v) = spec.svctype {
        body[20] = v;
    }
    if let Some(v) = spec.svcid {
        body[21] = v;
    }
    if let Some(v) = spec.priority {
        body[22] = v;
    }
    if let Some(v) = spec.svcproto {
        body[23] = v;
    }
    if let Some(v) = spec.svcflags {
        body[24..28].copy_from_slice(&v.to_be_bytes());
    }
    if let Some(IpAddr::V4(v4)) = spec.wcip {
        body[48..52].copy_from_slice(&v4.octets());
    }
    if let Some(v) = spec.hashrev {
        body[52..54].copy_from_slice(&v.to_be_bytes());
    }
    if let Some(v) = spec.weight {
        body[54..56].copy_from_slice(&v.to_be_bytes());
    }
    if let Some(v) = spec.changenum {
        body[96..100].copy_from_slice(&v.to_be_bytes());
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
