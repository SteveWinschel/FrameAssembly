//! DEC Spanning Tree Protocol (DEC STP) (`decstp`) Layer 2 wire builder.
//!
//! Standard: DEC Bridge Protocol (pre-IEEE 802.1D).

use crate::ast::DecstpSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;
use alloc::vec::Vec;

/// Builds a `decstp` Layer 2 Ethernet frame from `spec` and `payload_bytes`.
pub fn build_decstp_frame(
    ctx: &WireContext<'_>,
    spec: &DecstpSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let protoid = spec.protoid.unwrap_or(0x81);
    let ver = spec.version.unwrap_or(1);
    let bpdutype = spec.bpdutype.unwrap_or(2);
    let flags = spec.flags.unwrap_or(0);
    let rootprio = spec.rootprio.unwrap_or(32768);
    let rootmac = spec.rootmac.unwrap_or([0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB]);
    let rootcost = spec.rootcost.unwrap_or(0);
    let bridgeprio = spec.bridgeprio.unwrap_or(32768);
    let bridgemac = spec
        .bridgemac
        .unwrap_or([0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB]);
    let portid = spec.portid.unwrap_or(1);
    let msgage = spec.msgage.unwrap_or(0);
    let maxage = spec.maxage.unwrap_or(20);
    let hellotime = spec.hellotime.unwrap_or(2);
    let fwddelay = spec.fwddelay.unwrap_or(15);
    let mut body = Vec::with_capacity(28 + payload_bytes.len());
    body.push(protoid);
    body.push(ver);
    body.push(bpdutype);
    body.push(flags);
    body.extend_from_slice(&rootprio.to_be_bytes());
    body.extend_from_slice(&rootmac);
    body.extend_from_slice(&rootcost.to_be_bytes());
    body.extend_from_slice(&bridgeprio.to_be_bytes());
    body.extend_from_slice(&bridgemac);
    body.push(portid);
    body.push(msgage);
    body.push(maxage);
    body.push(hellotime);
    body.push(fwddelay);
    body.push(0);
    let dst_mac = ctx.dst_mac;
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        dst_mac,
        ctx.l2,
        0x8038,
        &body,
    ))
}
