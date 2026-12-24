//! Ad hoc On-Demand Distance Vector Routing (AODV) (`aodv`) wire builder.
//!
//! Standard: RFC 3561.

use crate::ast::AodvSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr};

/// Builds a `aodv` wire payload from `spec` and `payload_bytes`.
pub fn build_aodv_payload(
    _ctx: &WireContext<'_>,
    spec: &AodvSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut msgtype = spec.msgtype.unwrap_or(1);
    if spec.rreq == Some(true) {
        msgtype = 1;
    }
    if spec.rrep == Some(true) {
        msgtype = 2;
    }
    if spec.rerr == Some(true) {
        msgtype = 3;
    }
    if spec.rrepack == Some(true) {
        msgtype = 4;
    }
    let flags = spec.flags.unwrap_or(0);
    let hopcount = spec.hopcount.unwrap_or(0);
    let rreqid = spec.rreqid.unwrap_or(1);
    let dstip = match spec.dstip {
        Some(IpAddr::V4(v4)) => v4,
        _ => Ipv4Addr::new(10, 0, 0, 9),
    };
    let dstseq = spec.dstseq.unwrap_or(1);
    let origip = match spec.origip {
        Some(IpAddr::V4(v4)) => v4,
        _ => Ipv4Addr::new(10, 0, 0, 1),
    };
    let origseq = spec.origseq.unwrap_or(1);
    let lifetime = spec.lifetime.unwrap_or(3000);
    let mut body = Vec::with_capacity(24 + payload_bytes.len());
    body.push(msgtype);
    match msgtype {
        2 => {
            body.push(flags);
            body.push(0);
            body.push(hopcount);
            body.extend_from_slice(&dstip.octets());
            body.extend_from_slice(&dstseq.to_be_bytes());
            body.extend_from_slice(&origip.octets());
            body.extend_from_slice(&lifetime.to_be_bytes());
        }
        3 => {
            body.push(flags);
            body.push(0);
            body.push(1);
            body.extend_from_slice(&dstip.octets());
            body.extend_from_slice(&dstseq.to_be_bytes());
        }
        4 => {
            body.push(0);
        }
        _ => {
            body.push(flags);
            body.push(0);
            body.push(hopcount);
            body.extend_from_slice(&rreqid.to_be_bytes());
            body.extend_from_slice(&dstip.octets());
            body.extend_from_slice(&dstseq.to_be_bytes());
            body.extend_from_slice(&origip.octets());
            body.extend_from_slice(&origseq.to_be_bytes());
        }
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
