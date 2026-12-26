//! 29West LBT Reliable Unicast (`lbtru`) Layer 7 wire payload builder.
//!
//! Standard: Informatica Ultra Messaging LBT-RU Wire Protocol (UDP 14360-14389).

use alloc::vec::Vec;

use crate::ast::LbtruSpec;
use crate::builders::WireContext;

/// Builds an `lbtru` wire payload from `spec` and `payload_bytes`.
pub fn build_lbtru_payload(
    _ctx: &WireContext<'_>,
    spec: &LbtruSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let version = spec.version.unwrap_or(0) & 0x0F;
    let msgtype = spec.msgtype.unwrap_or(0) & 0x0F;
    let nexthdr = spec.nexthdr.unwrap_or(0);
    let flags = spec.flags.unwrap_or(0);
    let sqn = spec.sqn.unwrap_or(0);
    let trailsqn = spec.trailsqn.unwrap_or(0);
    let leadsqn = spec.leadsqn.unwrap_or(0);
    let sessionid = spec.sessionid.unwrap_or(0);

    let mut out = Vec::with_capacity(20 + payload_bytes.len());
    out.push((version << 4) | msgtype);
    out.push(nexthdr);
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&sqn.to_be_bytes());
    out.extend_from_slice(&trailsqn.to_be_bytes());
    out.extend_from_slice(&leadsqn.to_be_bytes());
    out.extend_from_slice(&sessionid.to_be_bytes());
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
