//! Cabletron / Enterasys InterSwitch Message Protocol (ISMP) (`ismp`) Layer 2 wire builder.
//!
//! Standard: Cabletron ISMP Wire Format (0x81FD).

use crate::ast::IsmpSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;
use alloc::vec::Vec;
use core::net::IpAddr;

/// Builds a `ismp` Layer 2 Ethernet frame from `spec` and `payload_bytes`.
pub fn build_ismp_frame(
    ctx: &WireContext<'_>,
    spec: &IsmpSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let ver = spec.version.unwrap_or(1);
    let msgtype = spec.msgtype.unwrap_or(1);
    let seqnum = spec.seqnum.unwrap_or(0);
    let code = spec.code.unwrap_or(0);
    let edpver = spec.edpver.unwrap_or(0);
    let edptype = spec.edptype.unwrap_or(0);
    let holdtime = spec.holdtime.unwrap_or(0);
    let ip = match spec.ipaddr {
        Some(IpAddr::V4(v4)) => v4.octets(),
        _ => [0; 4],
    };
    let vlanid = spec.vlanid.unwrap_or(0) & 0x0FFF;
    let padlen = spec.padlen.unwrap_or(40);
    let mut body = Vec::with_capacity(usize::from(padlen) + 6 + payload_bytes.len());
    body.push(0);
    body.push(ver);
    body.push(0);
    body.push(msgtype);
    body.extend_from_slice(&seqnum.to_be_bytes());
    body.extend_from_slice(&code.to_be_bytes());
    body.push(edpver);
    body.push(edptype);
    body.extend_from_slice(&holdtime.to_be_bytes());
    body.extend_from_slice(&ip);
    body.extend_from_slice(&vlanid.to_be_bytes());
    let target = (6 + usize::from(padlen)).max(18);
    body.resize(target, 0);
    let dst_mac = ctx.dst_mac;
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        dst_mac,
        ctx.l2,
        0x81FD,
        &body,
    ))
}
