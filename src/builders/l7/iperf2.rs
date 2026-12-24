//! iPerf2 Packet Data (`iperf2`) Layer 7 wire payload builder.
//!
//! Standard: iPerf 2.x Wire Header Format (default TCP/UDP 5001).

use alloc::vec::Vec;

use crate::ast::Iperf2Spec;
use crate::builders::WireContext;

/// Builds an `iperf2` wire payload from `spec` and `payload_bytes`.
pub fn build_iperf2_payload(
    _ctx: &WireContext<'_>,
    spec: &Iperf2Spec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(48 + payload_bytes.len());
    out.extend_from_slice(&spec.seqnum.unwrap_or(1).to_be_bytes());
    out.extend_from_slice(&spec.sec.unwrap_or(1_700_000_000).to_be_bytes());
    out.extend_from_slice(&spec.usec.unwrap_or(123_456).to_be_bytes());
    out.extend_from_slice(&spec.flags.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&spec.numthreads.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&spec.clientport.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&spec.buflen.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&spec.bandwidth.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&spec.amount.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&[0u8; 12]);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
