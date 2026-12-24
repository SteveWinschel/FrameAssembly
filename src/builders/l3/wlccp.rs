//! Cisco Wireless LAN Context Control Protocol (WLCCP) (`wlccp`) wire builder.
//!
//! Standard: Cisco WLCCP (UDP 2887).

use crate::ast::WlccpSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Builds a `wlccp` wire payload from `spec` and `payload_bytes`.
pub fn build_wlccp_payload(
    _ctx: &WireContext<'_>,
    spec: &WlccpSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let ver = spec.version.unwrap_or(0xC1);
    let msgtype = spec.msgtype.unwrap_or(1);
    let flags = spec.flags.unwrap_or(0);
    let seqno = spec.seqno.unwrap_or(0);
    let srcaddr = spec.srcaddr.unwrap_or([0; 6]);
    let dstaddr = spec.dstaddr.unwrap_or([0; 6]);
    let hopcount = spec.hopcount.unwrap_or(0);
    let prio = spec.priority.unwrap_or(0);
    let age = spec.age.unwrap_or(0);
    let has_ext = dstaddr != [0; 6] || hopcount != 0 || prio != 0 || age != 0;
    let mut body = Vec::with_capacity(28 + payload_bytes.len());
    body.push(ver);
    body.push(msgtype);
    let length = spec.length.unwrap_or(if has_ext { 24 } else { 16 });
    body.extend_from_slice(&length.to_be_bytes());
    body.push(flags);
    body.push(hopcount);
    body.extend_from_slice(&seqno.to_be_bytes());
    body.extend_from_slice(&srcaddr);
    body.push(prio);
    body.push(0);
    if has_ext {
        body.extend_from_slice(&dstaddr);
        body.extend_from_slice(&age.to_be_bytes());
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
