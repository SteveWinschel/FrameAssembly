//! Veritas Low Latency Transport (LLT) (`llt`) Layer 2 wire builder.
//!
//! Standard: Veritas Cluster Server LLT Wire Format (0xCAFE).

use crate::ast::LltSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;
use alloc::vec::Vec;

/// Builds a `llt` Layer 2 Ethernet frame from `spec` and `payload_bytes`.
pub fn build_llt_frame(
    ctx: &WireContext<'_>,
    spec: &LltSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let ver = spec.version.unwrap_or(5);
    let flags = spec.flags.unwrap_or(0);
    let msgtype = spec.msgtype.unwrap_or(1);
    let clusterid = spec.clusterid.unwrap_or(0);
    let nodeid = spec.nodeid.unwrap_or(0);
    let dstnode = spec.dstnode.unwrap_or(0);
    let linkid = spec.linkid.unwrap_or(0);
    let seqnum = spec.seqnum.unwrap_or(0);
    let ackseq = spec.ackseq.unwrap_or(0);
    let port = spec.port.unwrap_or(0);
    let mut body = Vec::with_capacity(46 + payload_bytes.len());
    body.push(ver);
    body.push(flags);
    body.push(msgtype);
    body.push(port);
    body.extend_from_slice(&clusterid.to_be_bytes());
    body.push(nodeid);
    body.push(dstnode);
    body.push(linkid);
    body.push(0);
    body.extend_from_slice(&seqnum.to_be_bytes());
    body.extend_from_slice(&ackseq.to_be_bytes());
    body.resize(46, 0);
    let dst_mac = ctx.dst_mac;
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        dst_mac,
        ctx.l2,
        0xCAFE,
        &body,
    ))
}
