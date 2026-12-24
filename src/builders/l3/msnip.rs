//! Multicast Source Notification of Interest Protocol (`msnip`) Layer 3 wire payload builder.
//!
//! Standard: draft-ietf-magma-msnip (IGMP message type 0x23).

use alloc::vec::Vec;

use crate::ast::MsnipSpec;
use crate::builders::WireContext;
use crate::builders::carriers::internet_checksum;

/// Builds a `msnip` wire payload from `spec` and `payload_bytes`.
pub fn build_msnip_payload(
    _ctx: &WireContext<'_>,
    spec: &MsnipSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let msgtype = spec.msgtype.unwrap_or(0x23);
    let mut body = Vec::with_capacity(8 + payload_bytes.len());
    body.push(msgtype);
    body.extend_from_slice(&[0u8; 7]);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    let csum = internet_checksum(&body);
    body[2..4].copy_from_slice(&csum.to_be_bytes());
    body
}
