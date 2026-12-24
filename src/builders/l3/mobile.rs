//! IP Mobility Minimal Encapsulation (RFC 2004) (`mobile`) Layer 3 wire payload builder.
//!
//! Standard: RFC 2004 (IANA 55).

use alloc::vec::Vec;
use core::net::IpAddr;

use crate::ast::MobileSpec;
use crate::builders::WireContext;
use crate::builders::carriers::internet_checksum;

/// Builds a `mobile` wire payload from `spec` and `payload_bytes`.
pub fn build_mobile_payload(
    _ctx: &WireContext<'_>,
    spec: &MobileSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let proto = spec.proto.unwrap_or(17);
    let srcpresent = spec.srcpresent.unwrap_or(false);
    let reserved = spec.reserved.unwrap_or(0) & 0x7F;
    let origdst = match spec.origdst {
        Some(IpAddr::V4(v4)) => v4.octets(),
        _ => [10, 0, 0, 2],
    };
    let mut body = Vec::with_capacity((if srcpresent { 12 } else { 8 }) + payload_bytes.len());
    body.push(proto);
    body.push((u8::from(srcpresent) << 7) | reserved);
    body.extend_from_slice(&[0, 0]);
    body.extend_from_slice(&origdst);
    if srcpresent {
        let origsrc = match spec.origsrc {
            Some(IpAddr::V4(v4)) => v4.octets(),
            _ => [10, 0, 0, 1],
        };
        body.extend_from_slice(&origsrc);
    }
    let csum = match spec.checksum {
        Some(c) if c != 0 => c,
        _ => internet_checksum(&body),
    };
    body[2..4].copy_from_slice(&csum.to_be_bytes());
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
