//! Banyan VINES Fragmentation Protocol (FRP) (`vinesfrp`) wire builder.
//!
//! Standard: Banyan VINES FRP (IANA IP Proto 83).

use crate::ast::VinesfrpSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Builds a `vinesfrp` wire payload from `spec` and `payload_bytes`.
pub fn build_vinesfrp_payload(
    _ctx: &WireContext<'_>,
    spec: &VinesfrpSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let seqno = spec.seqno.unwrap_or(1);
    let mut flags = spec.flags.unwrap_or(3);
    if let Some(b) = spec.bom {
        flags = if b { flags | 1 } else { flags & !1 };
    }
    if let Some(e) = spec.eom {
        flags = if e { flags | 2 } else { flags & !2 };
    }
    let res = spec.reserved.unwrap_or(0);
    let vipcksum = spec.vipcksum.unwrap_or(0xFFFF);
    let vipproto = spec.vipproto.unwrap_or(1);
    let dstnet = spec.dstnet.unwrap_or(1);
    let dstsub = spec.dstsub.unwrap_or(1);
    let srcnet = spec.srcnet.unwrap_or(1);
    let srcsub = spec.srcsub.unwrap_or(2);
    let mut body = Vec::with_capacity(22 + payload_bytes.len());
    body.extend_from_slice(&seqno.to_be_bytes());
    body.push(flags);
    body.push(res);
    body.extend_from_slice(&vipcksum.to_be_bytes());
    body.extend_from_slice(&18u16.to_be_bytes());
    body.push(0);
    body.push(vipproto);
    body.extend_from_slice(&dstnet.to_be_bytes());
    body.extend_from_slice(&dstsub.to_be_bytes());
    body.extend_from_slice(&srcnet.to_be_bytes());
    body.extend_from_slice(&srcsub.to_be_bytes());
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
