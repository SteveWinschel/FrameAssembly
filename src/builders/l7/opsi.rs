//! Open Policy Service Interface (OPSI) (`opsi`) Layer 7 wire payload builder.
//!
//! Standard: OPSI RADIUS-like telecom policy control spec (Wireshark packet-opsi.c).

use alloc::vec::Vec;

use crate::ast::OpsiSpec;
use crate::builders::WireContext;

/// Builds a `opsi` wire payload from `spec` and `payload_bytes`.
pub fn build_opsi_payload(
    _ctx: &WireContext<'_>,
    spec: &OpsiSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut attrs = Vec::new();
    if let Some(user) = spec.username {
        let ub = user.as_bytes();
        let n = ub.len().min(253);
        attrs.push(1u8);
        attrs.push((n + 2) as u8);
        attrs.extend_from_slice(&ub[..n]);
    }
    if let Some(ip) = spec.nasip {
        attrs.push(4u8);
        attrs.push(6u8);
        attrs.extend_from_slice(&ip.octets());
    }
    let total_len = (8 + attrs.len()).min(u16::MAX as usize) as u16;
    let length = spec.length.unwrap_or(total_len);
    let mut body = Vec::with_capacity(8 + attrs.len() + payload_bytes.len());
    body.push(spec.major.unwrap_or(1));
    body.push(spec.minor.unwrap_or(0));
    body.push(spec.opcode.unwrap_or(1));
    body.push(spec.hook.unwrap_or(0));
    body.extend_from_slice(&length.to_be_bytes());
    body.extend_from_slice(&spec.sessionid.unwrap_or(0).to_be_bytes());
    body.extend_from_slice(&attrs);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
