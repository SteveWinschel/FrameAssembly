//! DECnet Phase IV DNA Routing (`decdna`) Layer 2 wire builder.
//!
//! Standard: DECnet Phase IV DNA Routing Spec (AA-X435A-TK).

use crate::ast::DecdnaSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;
use alloc::vec::Vec;

/// Builds a `decdna` Layer 2 Ethernet frame from `spec` and `payload_bytes`.
pub fn build_decdna_frame(
    ctx: &WireContext<'_>,
    spec: &DecdnaSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let length = spec.length.unwrap_or(13);
    let mut msgflags = spec.msgflags.unwrap_or(0x0B);
    if spec.routerhello == Some(true) {
        msgflags = 0x0B;
    }
    if spec.endnodehello == Some(true) {
        msgflags = 0x0D;
    }
    let ver = spec.version.unwrap_or(2);
    let eco = spec.eco.unwrap_or(0);
    let usereco = spec.usereco.unwrap_or(0);
    let iinfo = spec.iinfo.unwrap_or(2);
    let blksize = spec.blksize.unwrap_or(1498);
    let priority = spec.priority;
    let area = spec.area;
    let hellotimer = spec.hellotimer;
    let mut body = Vec::with_capacity(46 + payload_bytes.len());
    body.extend_from_slice(&length.to_le_bytes());
    body.push(msgflags);
    body.push(ver);
    body.push(eco);
    body.push(usereco);
    if let Some(nid) = spec.nodeid.as_deref() {
        for i in 0..6 {
            body.push(nid.get(i).copied().unwrap_or(0));
        }
    } else {
        body.extend_from_slice(&[0xAA, 0x00, 0x04, 0x00, 0x01, 0x04]);
    }
    body.push(iinfo);
    body.extend_from_slice(&blksize.to_le_bytes());
    body.push(priority.unwrap_or(0));
    body.push(area.unwrap_or(0));
    body.extend_from_slice(&hellotimer.unwrap_or(0).to_le_bytes());
    body.resize(46, 0);
    let dst_mac = ctx.dst_mac;
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        dst_mac,
        ctx.l2,
        0x6003,
        &body,
    ))
}
