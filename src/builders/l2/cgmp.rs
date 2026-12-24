//! Cisco Group Management Protocol (CGMP) (`cgmp`) Layer 2 wire builder.
//!
//! Standard: Cisco CGMP Specification (EtherType 0x2001 / SNAP 00:00:0C:2001).

use crate::ast::CgmpSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;
use alloc::vec::Vec;

/// Builds a `cgmp` Layer 2 Ethernet frame from `spec` and `payload_bytes`.
pub fn build_cgmp_frame(
    ctx: &WireContext<'_>,
    spec: &CgmpSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let ver = spec.version.unwrap_or(1) & 0x0F;
    let mut msgtype = spec.msgtype.unwrap_or(1) & 0x0F;
    if spec.join == Some(true) {
        msgtype = 0;
    }
    if spec.leave == Some(true) {
        msgtype = 1;
    }
    let has_pair2 = spec.gda2.is_some() || spec.usa2.is_some();
    let count = spec.count.unwrap_or(if has_pair2 { 2 } else { 1 });
    let res = spec.reserved.unwrap_or(0);
    let gda = spec.gda.unwrap_or([0x01, 0x00, 0x5E, 0x00, 0x00, 0x01]);
    let usa = spec.usa.unwrap_or([0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB]);
    let mut body = Vec::with_capacity(28 + payload_bytes.len());
    body.push((ver << 4) | msgtype);
    body.push((res >> 8) as u8);
    body.push(count);
    body.push(res as u8);
    body.extend_from_slice(&gda);
    body.extend_from_slice(&usa);
    if has_pair2 {
        body.extend_from_slice(&spec.gda2.unwrap_or([0x01, 0x00, 0x5E, 0x00, 0x00, 0x02]));
        body.extend_from_slice(&spec.usa2.unwrap_or([0x66, 0x77, 0x88, 0x99, 0xAA, 0xBC]));
    }
    let dst_mac = ctx.dst_mac;
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        dst_mac,
        ctx.l2,
        0x2001,
        &body,
    ))
}
