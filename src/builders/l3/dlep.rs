//! Dynamic Link Exchange Protocol (DLEP) (`dlep`) wire builder.
//!
//! Standard: RFC 8175.

use crate::ast::DlepSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Builds a `dlep` wire payload from `spec` and `payload_bytes`.
pub fn build_dlep_payload(
    _ctx: &WireContext<'_>,
    spec: &DlepSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut msgtype = spec.msgtype.unwrap_or(1);
    if spec.discovery == Some(true) {
        msgtype = 1;
    }
    if spec.offer == Some(true) {
        msgtype = 2;
    }
    if spec.init == Some(true) {
        msgtype = 3;
    }
    if spec.heartbeat == Some(true) {
        msgtype = 5;
    }
    if spec.terminate == Some(true) {
        msgtype = 6;
    }
    if spec.destup == Some(true) {
        msgtype = 10;
    }
    if spec.metrics == Some(true) {
        msgtype = 12;
    }
    let mut items = Vec::with_capacity(48);
    if let Some(peer) = spec.peer {
        let pb = peer.as_bytes();
        items.extend_from_slice(&4u16.to_be_bytes());
        items.extend_from_slice(&(pb.len() as u16).to_be_bytes());
        items.extend_from_slice(pb);
    }
    if let Some(mac) = spec.macaddr {
        items.extend_from_slice(&6u16.to_be_bytes());
        items.extend_from_slice(&6u16.to_be_bytes());
        items.extend_from_slice(&mac);
    }
    if let Some(mdr) = spec.mdr {
        items.extend_from_slice(&14u16.to_be_bytes());
        items.extend_from_slice(&8u16.to_be_bytes());
        items.extend_from_slice(&mdr.to_be_bytes());
    }
    if let Some(lat) = spec.latency {
        items.extend_from_slice(&16u16.to_be_bytes());
        items.extend_from_slice(&8u16.to_be_bytes());
        items.extend_from_slice(&lat.to_be_bytes());
    }
    if let Some(intv) = spec.interval {
        items.extend_from_slice(&5u16.to_be_bytes());
        items.extend_from_slice(&4u16.to_be_bytes());
        items.extend_from_slice(&intv.to_be_bytes());
    }
    let mut body = Vec::with_capacity(8 + items.len() + payload_bytes.len());
    body.extend_from_slice(b"DLEP");
    body.extend_from_slice(&msgtype.to_be_bytes());
    body.extend_from_slice(&(items.len() as u16).to_be_bytes());
    body.extend_from_slice(&items);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
