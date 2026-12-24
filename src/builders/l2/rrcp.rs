//! Realtek Remote Control Protocol (RRCP) (`rrcp`) Layer 2 wire builder.
//!
//! Standard: OpenRRCP / Realtek RTL8324/8326 Spec.

use crate::ast::RrcpSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;
use alloc::vec::Vec;

/// Builds a `rrcp` Layer 2 Ethernet frame from `spec` and `payload_bytes`.
pub fn build_rrcp_frame(
    ctx: &WireContext<'_>,
    spec: &RrcpSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let proto = spec.proto.unwrap_or(1);
    let mut opcode = spec.opcode.unwrap_or(0) & 0x7F;
    if spec.hello == Some(true) {
        opcode = 0;
    }
    if spec.get == Some(true) {
        opcode = 1;
    }
    if spec.set == Some(true) {
        opcode = 2;
    }
    let reply = spec.reply.unwrap_or(false);
    let op_byte = opcode | (u8::from(reply) << 7);
    let authkey = spec.authkey.unwrap_or(0x2379);
    let regaddr = spec.regaddr.unwrap_or(0);
    let regdata = spec.regdata.unwrap_or(0);
    let downlink = spec.downlink.unwrap_or(0);
    let uplink = spec.uplink.unwrap_or(0);
    let uplinkmac = spec.uplinkmac.unwrap_or([0; 6]);
    let chipid = spec.chipid.unwrap_or(0);
    let vendorid = spec.vendorid.unwrap_or(0);
    let mut body = Vec::with_capacity(46 + payload_bytes.len());
    body.push(proto);
    body.push(op_byte);
    body.extend_from_slice(&authkey.to_be_bytes());
    if opcode == 0 {
        body.push(downlink);
        body.push(uplink);
        body.extend_from_slice(&uplinkmac);
        body.extend_from_slice(&chipid.to_be_bytes());
        body.extend_from_slice(&vendorid.to_be_bytes());
    } else {
        body.extend_from_slice(&regaddr.to_le_bytes());
        body.extend_from_slice(&regdata.to_le_bytes());
    }
    body.resize(46, 0);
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
