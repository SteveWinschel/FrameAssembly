//! RSVP-E2E-IGNORE Aggregation Header (`rsvpe2ei`) Layer 3 wire payload builder.
//!
//! Standard: RFC 3175 §4 (IANA 134).

use alloc::vec::Vec;

use crate::ast::Rsvpe2eiSpec;
use crate::builders::WireContext;
use crate::builders::carriers::internet_checksum;

/// Builds a `rsvpe2ei` wire payload from `spec` and `payload_bytes`.
pub fn build_rsvpe2ei_payload(
    _ctx: &WireContext<'_>,
    spec: &Rsvpe2eiSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let version = spec.version.unwrap_or(1) & 0x0F;
    let flags = spec.flags.unwrap_or(0) & 0x0F;
    let msgtype = spec.msgtype.unwrap_or(1);
    let sendttl = spec.sendttl.unwrap_or(64);
    let reserved = spec.reserved.unwrap_or(0);
    let msglen = spec.msglen.unwrap_or(8);
    let mut body = Vec::with_capacity(8 + payload_bytes.len());
    body.push((version << 4) | flags);
    body.push(msgtype);
    body.extend_from_slice(&[0, 0]);
    body.push(sendttl);
    body.push(reserved);
    body.extend_from_slice(&msglen.to_be_bytes());
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    let csum = match spec.checksum {
        Some(c) if c != 0 => c,
        _ => internet_checksum(&body),
    };
    body[2..4].copy_from_slice(&csum.to_be_bytes());
    body
}
