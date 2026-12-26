//! Dynamic DNS Tools Protocol (`ddtp`) Layer 7 wire payload builder.
//!
//! Standard: DDT Dynamic DNS Tools Protocol v4 (UDP 1052).

use alloc::vec::Vec;
use core::net::IpAddr;

use crate::ast::DdtpSpec;
use crate::builders::WireContext;

/// Builds a `ddtp` wire payload from `spec` and `payload_bytes`.
pub fn build_ddtp_payload(
    _ctx: &WireContext<'_>,
    spec: &DdtpSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let has_tail = spec.status.is_some() || spec.dummy.is_some();
    let ip = match spec.ipaddr {
        Some(IpAddr::V4(v4)) => v4.octets(),
        _ => [10, 0, 0, 1],
    };
    let mut out = Vec::with_capacity(if has_tail { 32 } else { 24 } + payload_bytes.len());
    out.extend_from_slice(&spec.version.unwrap_or(1).to_be_bytes());
    out.extend_from_slice(&spec.encrypt.unwrap_or(1).to_be_bytes());
    out.extend_from_slice(&spec.hostid.unwrap_or(1).to_be_bytes());
    out.extend_from_slice(&spec.msgtype.unwrap_or(1).to_be_bytes());
    out.extend_from_slice(&spec.opcode.unwrap_or(1).to_be_bytes());
    out.extend_from_slice(&ip);
    if has_tail {
        out.extend_from_slice(&spec.status.unwrap_or(0).to_be_bytes());
        out.extend_from_slice(&spec.dummy.unwrap_or(0).to_be_bytes());
    }
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
