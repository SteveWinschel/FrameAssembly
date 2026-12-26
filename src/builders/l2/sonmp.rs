//! Nortel / Avaya Discovery Protocol (SONMP) (`sonmp`) Layer 2 wire builder.
//!
//! Standard: Nortel SONMP / Bay Networks NDP (SNAP 00:00:81 PID 0x01A2).

use crate::ast::SonmpSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;
use alloc::vec::Vec;
use core::net::IpAddr;

/// Builds a `sonmp` Layer 2 Ethernet frame from `spec` and `payload_bytes`.
pub fn build_sonmp_frame(
    ctx: &WireContext<'_>,
    spec: &SonmpSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let ip = match spec.ipaddr {
        Some(IpAddr::V4(v4)) => v4.octets(),
        _ => [0, 0, 0, 0],
    };
    let seg = spec.segmentid.unwrap_or(0) & 0x00FF_FFFF;
    let chassis = spec.chassis.unwrap_or(1);
    let backplane = spec.backplane.unwrap_or(1);
    let state = spec.state.unwrap_or(1);
    let numlinks = spec.numlinks.unwrap_or(1);
    let slot = spec.slot.unwrap_or(0);
    let port = spec.port.unwrap_or(0);
    let mut body = Vec::with_capacity(22 + payload_bytes.len());
    body.extend_from_slice(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x81, 0x01, 0xA2]);
    body.extend_from_slice(&ip);
    body.push((seg >> 16) as u8);
    body.push((seg >> 8) as u8);
    body.push(seg as u8);
    body.push(chassis);
    body.push(backplane);
    body.push(state);
    body.push(numlinks);
    body.push(slot);
    body.push(port);
    body.push(0);
    let dst_mac = if spec.global == Some(true) {
        [0x01, 0x00, 0x81, 0x00, 0x01, 0x00]
    } else if spec.local == Some(true) {
        [0x01, 0x00, 0x81, 0x00, 0x01, 0x01]
    } else {
        ctx.dst_mac
    };
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        dst_mac,
        ctx.l2,
        body.len() as u16,
        &body,
    ))
}
