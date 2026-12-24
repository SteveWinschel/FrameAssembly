//! B.A.T.M.A.N. Layer 3 Mesh Routing (`batman`) wire builder.
//!
//! Standard: draft-wunderlich-openmesh-manet-routing-00 (UDP 4305).

use crate::ast::BatmanSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr};

/// Builds a `batman` wire payload from `spec` and `payload_bytes`.
pub fn build_batman_payload(
    _ctx: &WireContext<'_>,
    spec: &BatmanSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let ver = spec.version.unwrap_or(3);
    let flags = spec.flags.unwrap_or(0);
    let batttl = spec.batttl.unwrap_or(50);
    let gwflags = spec.gwflags.unwrap_or(0);
    let seqno = spec.seqno.unwrap_or(1);
    let gwport = spec.gwport.unwrap_or(0);
    let orig = match spec.orig {
        Some(IpAddr::V4(v4)) => v4,
        _ => Ipv4Addr::new(10, 0, 0, 1),
    };
    let oldorig = match spec.oldorig {
        Some(IpAddr::V4(v4)) => v4,
        _ => Ipv4Addr::new(10, 0, 0, 1),
    };
    let tq = spec.tq.unwrap_or(255);
    let has_hna = spec.hnaip.is_some();
    let hnacount = spec.hnacount.unwrap_or(u8::from(has_hna));
    let mut body = Vec::with_capacity(24 + payload_bytes.len());
    body.push(ver);
    body.push(flags);
    body.push(batttl);
    body.push(gwflags);
    body.extend_from_slice(&seqno.to_be_bytes());
    body.extend_from_slice(&gwport.to_be_bytes());
    body.extend_from_slice(&orig.octets());
    body.extend_from_slice(&oldorig.octets());
    body.push(tq);
    body.push(hnacount);
    if let Some(IpAddr::V4(hna)) = spec.hnaip {
        body.extend_from_slice(&hna.octets());
        body.push(spec.hnamask.unwrap_or(24));
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
