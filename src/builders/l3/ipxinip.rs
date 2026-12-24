//! IPX-in-IP Encapsulation (`ipxinip`) Layer 3 wire payload builder.
//!
//! Standard: RFC 1234 / IANA 111.

use alloc::vec::Vec;

use crate::ast::IpxinipSpec;
use crate::builders::WireContext;

/// Builds a `ipxinip` wire payload from `spec` and `payload_bytes`.
pub fn build_ipxinip_payload(
    _ctx: &WireContext<'_>,
    spec: &IpxinipSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let checksum = spec.checksum.unwrap_or(0xFFFF);
    let ipxlen = spec.ipxlen.unwrap_or(30);
    let hops = spec.hops.unwrap_or(0);
    let pkttype = spec.pkttype.unwrap_or(0);
    let dstnet = spec.dstnet.unwrap_or(0);
    let dstsock = spec.dstsock.unwrap_or(0);
    let srcnet = spec.srcnet.unwrap_or(0);
    let srcsock = spec.srcsock.unwrap_or(0);
    let mut dstnode = [0u8; 6];
    if let Some(d) = spec.dstnode.as_deref() {
        let n = d.len().min(6);
        dstnode[..n].copy_from_slice(&d[..n]);
    }
    let mut srcnode = [0u8; 6];
    if let Some(s) = spec.srcnode.as_deref() {
        let n = s.len().min(6);
        srcnode[..n].copy_from_slice(&s[..n]);
    }
    let mut body = Vec::with_capacity(30 + payload_bytes.len());
    body.extend_from_slice(&checksum.to_be_bytes());
    body.extend_from_slice(&ipxlen.to_be_bytes());
    body.push(hops);
    body.push(pkttype);
    body.extend_from_slice(&dstnet.to_be_bytes());
    body.extend_from_slice(&dstnode);
    body.extend_from_slice(&dstsock.to_be_bytes());
    body.extend_from_slice(&srcnet.to_be_bytes());
    body.extend_from_slice(&srcnode);
    body.extend_from_slice(&srcsock.to_be_bytes());
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
