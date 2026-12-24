//! Fortinet Single Sign-On (FSSO) (`fortinetsso`) Layer 7 wire payload builder.
//!
//! Standard: Fortinet FSSO Collector Agent Protocol (UDP 8000).

use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr};

use crate::ast::FortinetssoSpec;
use crate::builders::WireContext;

/// Builds a `fortinetsso` wire payload from `spec` and `payload_bytes`.
pub fn build_fortinetsso_payload(
    _ctx: &WireContext<'_>,
    spec: &FortinetssoSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let timestamp = spec.timestamp.unwrap_or(1_700_000_000);
    let client_ip = match spec.clientip {
        Some(IpAddr::V4(v4)) => v4.octets(),
        _ => Ipv4Addr::new(10, 0, 0, 1).octets(),
    };
    let user = spec.userstr.unwrap_or("user/domain/grp");
    let user_bytes = user.as_bytes();
    let default_plen = u16::try_from(user_bytes.len().saturating_add(1)).unwrap_or(u16::MAX);
    let payloadlen = spec.payloadlen.unwrap_or(default_plen);
    let total_len = spec.length.unwrap_or_else(|| {
        u16::try_from(12usize.saturating_add(user_bytes.len() + 1)).unwrap_or(u16::MAX)
    });

    let mut out = Vec::with_capacity(13 + user_bytes.len() + payload_bytes.len());
    out.extend_from_slice(&total_len.to_be_bytes());
    out.extend_from_slice(&timestamp.to_be_bytes());
    out.extend_from_slice(&client_ip);
    out.extend_from_slice(&payloadlen.to_be_bytes());
    out.extend_from_slice(user_bytes);
    out.push(0x00);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
