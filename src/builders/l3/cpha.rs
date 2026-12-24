//! Check Point High Availability Protocol (CPHA) (`cpha`) wire builder.
//!
//! Standard: Check Point ClusterXL CPHA (UDP 8116).

use crate::ast::CphaSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Builds a `cpha` wire payload from `spec` and `payload_bytes`.
pub fn build_cpha_payload(
    _ctx: &WireContext<'_>,
    spec: &CphaSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let magic = spec.magic.unwrap_or(0x1A90);
    let ver = spec.version.unwrap_or(6);
    let opcode = spec.opcode.unwrap_or(1);
    let clusterid = spec.clusterid.unwrap_or(0);
    let memberid = spec.memberid.unwrap_or(0);
    let state = spec.state.unwrap_or(0);
    let prio = spec.priority.unwrap_or(0);
    let seqno = spec.seqno.unwrap_or(0);
    let seed = spec.seed.unwrap_or(0);
    let ifnum = spec.ifnum.unwrap_or(0);
    let mut body = Vec::with_capacity(24 + payload_bytes.len());
    body.extend_from_slice(&magic.to_be_bytes());
    body.push(ver);
    body.push(opcode);
    body.extend_from_slice(&clusterid.to_be_bytes());
    body.extend_from_slice(&memberid.to_be_bytes());
    body.push(state);
    body.push(prio);
    body.extend_from_slice(&ifnum.to_be_bytes());
    body.extend_from_slice(&seqno.to_be_bytes());
    body.extend_from_slice(&seed.to_be_bytes());
    body.extend_from_slice(&[0, 0, 0, 0]);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
