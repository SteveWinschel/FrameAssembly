//! Realtek Loop Detection Protocol (RLDP) (`rldp`) Layer 2 wire builder.
//!
//! Standard: Realtek Layer 2 Protocol (0x8899 proto 0x03).

use crate::ast::RldpSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;
use alloc::vec::Vec;

/// Builds a `rldp` Layer 2 Ethernet frame from `spec` and `payload_bytes`.
pub fn build_rldp_frame(
    ctx: &WireContext<'_>,
    spec: &RldpSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let proto = spec.proto.unwrap_or(3);
    let opcode = spec.opcode.unwrap_or(0);
    let authkey = spec.authkey.unwrap_or(0x2379);
    let loopid = spec.loopid.unwrap_or(0);
    let srcportnum = spec.srcportnum.unwrap_or(0);
    let dstportnum = spec.dstportnum.unwrap_or(0);
    let devmac = spec.devmac.unwrap_or([0; 6]);
    let vlanid = spec.vlanid.unwrap_or(0) & 0x0FFF;
    let interval = spec.interval.unwrap_or(0);
    let padlen = spec.padlen.unwrap_or(42);
    let mut body = Vec::with_capacity(usize::from(padlen) + 4 + payload_bytes.len());
    body.push(proto);
    body.push(opcode);
    body.extend_from_slice(&authkey.to_be_bytes());
    body.extend_from_slice(&loopid.to_be_bytes());
    body.push(srcportnum);
    body.push(dstportnum);
    body.extend_from_slice(&devmac);
    body.extend_from_slice(&vlanid.to_be_bytes());
    body.extend_from_slice(&interval.to_be_bytes());
    let target = (4 + usize::from(padlen)).max(18);
    body.resize(target, 0);
    let dst_mac = ctx.dst_mac;
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        dst_mac,
        ctx.l2,
        0x8899,
        &body,
    ))
}
