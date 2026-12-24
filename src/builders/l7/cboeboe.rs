//! Cboe Binary Order Entry (BOE v2) (`cboeboe`) Layer 7 wire payload builder.
//!
//! Standard: Cboe BOE v2 Specification (<https://www.cboe.com/us/equities/support/technical/>).

use alloc::vec::Vec;

use crate::ast::CboeboeSpec;
use crate::builders::WireContext;

/// Builds a `cboeboe` wire payload from `spec` and `payload_bytes`.
pub fn build_cboeboe_payload(
    _ctx: &WireContext<'_>,
    spec: &CboeboeSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let startmarker = spec.startmarker.unwrap_or(0xBABA);
    let body = spec.body.as_deref().unwrap_or(&[]);
    let msglen = spec
        .msglen
        .unwrap_or_else(|| u16::try_from(8usize.saturating_add(body.len())).unwrap_or(u16::MAX));
    let msgtype = spec.msgtype.unwrap_or(9);
    let matchingunit = spec.matchingunit.unwrap_or(0);
    let seqno = spec.seqno.unwrap_or(1);

    let mut out = Vec::with_capacity(10 + body.len() + payload_bytes.len());
    out.extend_from_slice(&startmarker.to_be_bytes());
    out.extend_from_slice(&msglen.to_le_bytes());
    out.push(msgtype);
    out.push(matchingunit);
    out.extend_from_slice(&seqno.to_le_bytes());
    out.extend_from_slice(body);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
