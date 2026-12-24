//! HyperSCSI (SCSI over Ethernet) (`hyperscsi`) Layer 2 wire builder.
//!
//! Standard: HyperSCSI Protocol Spec (IEEE EtherType 0x889A).

use crate::ast::HyperscsiSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;
use alloc::vec::Vec;

/// Builds a `hyperscsi` Layer 2 Ethernet frame from `spec` and `payload_bytes`.
pub fn build_hyperscsi_frame(
    ctx: &WireContext<'_>,
    spec: &HyperscsiSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let ver = spec.version.unwrap_or(1) & 0x0F;
    let cmd = spec.cmd.unwrap_or(0);
    let tag = spec.tag.unwrap_or(1);
    let fragno = spec.fragno.unwrap_or(0) & 0x7F;
    let lastfrag = u8::from(spec.lastfrag.unwrap_or(false));
    let devid = spec.devid.unwrap_or(0);
    let lun = spec.lun.unwrap_or(0);
    let paylen = spec.paylen.unwrap_or(0);
    let status = spec.status.unwrap_or(0);
    let padlen = spec.padlen.unwrap_or(38);
    let mut body = Vec::with_capacity(12 + usize::from(padlen) + payload_bytes.len());
    body.push((ver << 4) | (lastfrag << 3));
    body.push(cmd);
    body.extend_from_slice(&tag.to_be_bytes());
    body.push(fragno);
    body.push(devid);
    body.push(lun);
    body.push(status);
    body.extend_from_slice(&paylen.to_be_bytes());
    let target = (8 + usize::from(padlen)).max(10 + usize::from(paylen));
    body.resize(target, 0);
    let dst_mac = ctx.dst_mac;
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        dst_mac,
        ctx.l2,
        0x889A,
        &body,
    ))
}
