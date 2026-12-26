//! 29West LBT Reliable Multicast (`lbtrm`) Layer 7 wire payload builder.
//!
//! Standard: Informatica Ultra Messaging LBT-RM Wire Protocol (UDP 14400).

use alloc::vec::Vec;

use crate::ast::LbtrmSpec;
use crate::builders::WireContext;

/// Builds an `lbtrm` wire payload from `spec` and `payload_bytes`.
pub fn build_lbtrm_payload(
    _ctx: &WireContext<'_>,
    spec: &LbtrmSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let version = spec.version.unwrap_or(0) & 0x0F;
    let msgtype = spec.msgtype.unwrap_or(0) & 0x0F;
    let nexthdr = spec.nexthdr.unwrap_or(0);
    let ucastport = spec.ucastport.unwrap_or(0);
    let sessionid = spec.sessionid.unwrap_or(0);
    let sqn = spec.sqn.unwrap_or(0);
    let trailsqn = spec.trailsqn.unwrap_or(0);
    let leadsqn = spec.leadsqn.unwrap_or(0);

    let mut out = Vec::with_capacity(21 + payload_bytes.len());
    out.push((version << 4) | msgtype);
    out.push(nexthdr);
    out.extend_from_slice(&ucastport.to_be_bytes());
    out.extend_from_slice(&sessionid.to_be_bytes());
    out.extend_from_slice(&sqn.to_be_bytes());
    out.extend_from_slice(&trailsqn.to_be_bytes());
    out.extend_from_slice(&leadsqn.to_be_bytes());
    if let Some(fectype) = spec.fectype {
        out.push(fectype);
    }
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
