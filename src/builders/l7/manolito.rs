//! Blubster/Piolet MANOLITO (`manolito`) Layer 7 wire payload builder.
//!
//! Standard: MANOLITO P2P Wire Protocol (UDP 41170).

use alloc::vec::Vec;
use core::net::Ipv4Addr;

use crate::ast::ManolitoSpec;
use crate::builders::WireContext;

/// Default source IPv4 address.
pub(crate) const DEFAULT_SRC_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
/// Default destination IPv4 address.
pub(crate) const DEFAULT_DST_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);

/// Builds a `manolito` wire payload from `spec` and `payload_bytes`.
pub fn build_manolito_payload(
    _ctx: &WireContext<'_>,
    spec: &ManolitoSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let text = spec.text.unwrap_or("").as_bytes();
    let mut body = Vec::with_capacity(20 + text.len() + payload_bytes.len());
    let srcip = spec
        .srcip
        .and_then(|s| s.parse::<Ipv4Addr>().ok())
        .unwrap_or(DEFAULT_SRC_IP);
    let dstip = spec
        .dstip
        .and_then(|s| s.parse::<Ipv4Addr>().ok())
        .unwrap_or(DEFAULT_DST_IP);
    body.extend_from_slice(&spec.checksum.unwrap_or(0).to_be_bytes());
    body.extend_from_slice(&spec.seqno.unwrap_or(1).to_be_bytes());
    body.extend_from_slice(&srcip.octets());
    body.extend_from_slice(&dstip.octets());
    body.extend_from_slice(&spec.options.unwrap_or(0).to_be_bytes());
    body.extend_from_slice(text);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
