//! Cisco GED-125 Protocol (`ged125`) Layer 7 wire payload builder.
//!
//! Standard: Cisco ICM GED-125 VRU/PG Interface Specification.

use alloc::vec::Vec;

use crate::ast::Ged125Spec;
use crate::builders::WireContext;

/// Builds a `ged125` wire payload from `spec` and `payload_bytes`.
pub fn build_ged125_payload(
    _ctx: &WireContext<'_>,
    spec: &Ged125Spec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let msgval = spec.msgval.unwrap_or(5);
    let invokeid = spec.invokeid.unwrap_or(1);
    let tail: [Option<u32>; 8] = [
        spec.dialogueid,
        spec.sendseqno,
        spec.status,
        spec.version,
        spec.idletimeout,
        spec.causecode,
        spec.serviceid,
        spec.callid,
    ];
    let tail_count = tail
        .iter()
        .rposition(Option::is_some)
        .map_or(0, |idx| idx + 1);
    let msg_len = u32::try_from(4usize.saturating_add(tail_count * 4)).unwrap_or(u32::MAX);

    let mut out = Vec::with_capacity(12 + tail_count * 4 + payload_bytes.len());
    out.extend_from_slice(&msg_len.to_be_bytes());
    out.extend_from_slice(&msgval.to_be_bytes());
    out.extend_from_slice(&invokeid.to_be_bytes());
    for field in &tail[..tail_count] {
        out.extend_from_slice(&field.unwrap_or(0).to_be_bytes());
    }
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
