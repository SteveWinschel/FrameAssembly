//! Optimized Link State Routing Protocol (OLSR) (`olsr`) wire builder.
//!
//! Standard: RFC 3626.

use crate::ast::OlsrSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr};

/// Builds a `olsr` wire payload from `spec` and `payload_bytes`.
pub fn build_olsr_payload(
    _ctx: &WireContext<'_>,
    spec: &OlsrSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let pktlen = spec.pktlen.unwrap_or(16);
    let pktseq = spec.pktseq.unwrap_or(1);
    let mut msgtype = spec.msgtype.unwrap_or(1);
    if spec.hello == Some(true) {
        msgtype = 1;
    }
    if spec.tcmsg == Some(true) {
        msgtype = 2;
    }
    if spec.mid == Some(true) {
        msgtype = 3;
    }
    if spec.hna == Some(true) {
        msgtype = 4;
    }
    let vtime = spec.vtime.unwrap_or(0x40);
    let msgsize = spec.msgsize.unwrap_or(12);
    let orig = match spec.origaddr {
        Some(IpAddr::V4(v4)) => v4,
        _ => Ipv4Addr::new(10, 0, 0, 1),
    };
    let hopttl = spec.hopttl.unwrap_or(1);
    let hopcount = spec.hopcount.unwrap_or(0);
    let msgseq = spec.msgseq.unwrap_or(1);
    let mut body = Vec::with_capacity(16 + payload_bytes.len());
    body.extend_from_slice(&pktlen.to_be_bytes());
    body.extend_from_slice(&pktseq.to_be_bytes());
    body.push(msgtype);
    body.push(vtime);
    body.extend_from_slice(&msgsize.to_be_bytes());
    body.extend_from_slice(&orig.octets());
    body.push(hopttl);
    body.push(hopcount);
    body.extend_from_slice(&msgseq.to_be_bytes());
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
