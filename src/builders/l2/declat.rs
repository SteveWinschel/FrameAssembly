//! DEC Local Area Transport (LAT) (`declat`) Layer 2 wire builder.
//!
//! Standard: DEC LAT Protocol Specification v5.2.

use crate::ast::DeclatSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;
use alloc::vec::Vec;

/// Builds a `declat` Layer 2 Ethernet frame from `spec` and `payload_bytes`.
pub fn build_declat_frame(
    ctx: &WireContext<'_>,
    spec: &DeclatSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let mut msgtype = spec.msgtype.unwrap_or(0) & 0x0F;
    if spec.run == Some(true) {
        msgtype = 0;
    }
    if spec.start == Some(true) {
        msgtype = 1;
    }
    if spec.stop == Some(true) {
        msgtype = 2;
    }
    if spec.service == Some(true) {
        msgtype = 10;
    }
    let rrf = u8::from(spec.rrf.unwrap_or(false));
    let master = u8::from(spec.master.unwrap_or(false));
    let numslots = spec.numslots.unwrap_or(0);
    let dstconn = spec.dstconn.unwrap_or(0);
    let srcconn = spec.srcconn.unwrap_or(0);
    let nextseq = spec.nextseq.unwrap_or(0);
    let ackseq = spec.ackseq.unwrap_or(0);
    let mut body = Vec::with_capacity(46 + payload_bytes.len());
    body.push((msgtype << 2) | (rrf << 1) | master);
    body.push(numslots);
    body.extend_from_slice(&dstconn.to_le_bytes());
    body.extend_from_slice(&srcconn.to_le_bytes());
    body.push(nextseq);
    body.push(ackseq);
    body.resize(46, 0);
    let dst_mac = ctx.dst_mac;
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        dst_mac,
        ctx.l2,
        0x6004,
        &body,
    ))
}
