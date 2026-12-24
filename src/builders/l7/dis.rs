//! Distributed Interactive Simulation (DIS) (`dis`) wire payload builder.
//!
//! Standard: IEEE 1278.1 / SISO-REF-010 (UDP `3000`).

use crate::ast::DisSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Parses a DIS PDU type keyword or numeric byte.
fn parse_pdutype(val: &str) -> u8 {
    match val {
        "entitystate" => 1,
        "fire" => 2,
        "detonation" => 3,
        "service" => 5,
        "collision" => 4,
        "ack" => 19,
        "comment" => 22,
        other => other.parse::<u8>().unwrap_or(1),
    }
}

/// Builds a `dis` wire payload from `spec` and `payload_bytes`.
pub fn build_dis_payload(
    _ctx: &WireContext<'_>,
    spec: &DisSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut out = alloc::vec![0u8; 144];
    out[0] = spec.version.unwrap_or(6);
    out[1] = spec.exerciseid.unwrap_or(1);
    out[2] = spec.pdutype.map_or(1, parse_pdutype);
    out[3] = spec.family.unwrap_or(1);
    out[4..8].copy_from_slice(&spec.timestamp.unwrap_or(0).to_be_bytes());
    out[8..10].copy_from_slice(&144u16.to_be_bytes());
    out[10..12].copy_from_slice(&spec.padding.unwrap_or(0).to_be_bytes());
    // Entity State PDU fields (IEEE 1278.1 Table 1).
    out[12..14].copy_from_slice(&spec.site.unwrap_or(0).to_be_bytes());
    out[14..16].copy_from_slice(&spec.appid.unwrap_or(0).to_be_bytes());
    out[16..18].copy_from_slice(&spec.entityid.unwrap_or(0).to_be_bytes());
    out[18] = spec.forceid.unwrap_or(0);
    out[20] = spec.kind.unwrap_or(0);
    out[21] = spec.domain.unwrap_or(0);
    out[22..24].copy_from_slice(&spec.country.unwrap_or(0).to_be_bytes());
    if let Some(m) = spec.marking.filter(|s| !s.is_empty()) {
        out[128] = 1; // ASCII character set
        let mb = m.as_bytes();
        let take = mb.len().min(11);
        out[129..129 + take].copy_from_slice(&mb[..take]);
    }
    out.extend_from_slice(payload_bytes);
    out
}
