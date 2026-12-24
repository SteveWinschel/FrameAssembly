//! Access Node Control Protocol (ANCP) (`ancp`) wire builder.
//!
//! Standard: RFC 6320.

use crate::ast::AncpSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Builds a `ancp` wire payload from `spec` and `payload_bytes`.
pub fn build_ancp_payload(
    _ctx: &WireContext<'_>,
    spec: &AncpSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let ver = spec.version.unwrap_or(50);
    let mut msgtype = spec.msgtype.unwrap_or(10);
    if spec.adjacency == Some(true) {
        msgtype = 10;
    }
    if spec.portup == Some(true) {
        msgtype = 80;
    }
    if spec.portdown == Some(true) {
        msgtype = 81;
    }
    let timer = spec.timer.unwrap_or(0);
    let part = spec.partitionid.unwrap_or(0);
    let tid = spec.transid.unwrap_or(0) & 0x00FF_FFFF;
    let sender = spec.sendername.unwrap_or([0; 6]);
    let receiver = spec.receivername.unwrap_or([0; 6]);
    let senderport = spec.senderport.unwrap_or(0);
    let has_ext = sender != [0; 6] || receiver != [0; 6] || senderport != 0;
    let mut body = Vec::with_capacity(28 + payload_bytes.len());
    body.push(ver);
    body.push(msgtype);
    body.extend_from_slice(&timer.to_be_bytes());
    let length = spec.length.unwrap_or(if has_ext { 28 } else { 20 });
    body.extend_from_slice(&length.to_be_bytes());
    body.push(part);
    body.push((tid >> 16) as u8);
    body.push((tid >> 8) as u8);
    body.push(tid as u8);
    if has_ext {
        body.extend_from_slice(&sender);
        body.extend_from_slice(&receiver);
        body.extend_from_slice(&senderport.to_be_bytes());
        body.extend_from_slice(&[0, 0]);
    } else {
        body.resize(20, 0);
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
