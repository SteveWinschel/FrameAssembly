//! Mitsubishi Seamless Message Protocol (SLMP) (`slmp`) Layer 2 wire builder.
//!
//! Standard: Mitsubishi CC-Link IE / SLMP 3E Binary (EtherType 0x88D1 / TCP+UDP 5007).

use alloc::vec::Vec;

use crate::ast::SlmpSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;

/// Default zero-modifier `slmp` wire body verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x50, 0x00, 0x00, 0xFF, 0xFF, 0x03, 0x00, 0x0C, 0x00, 0x10, 0x00, 0x01, 0x04, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Builds a `slmp` Ethernet frame from `spec` and `payload_bytes`.
pub fn build_slmp_frame(
    ctx: &WireContext<'_>,
    spec: &SlmpSpec,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let subheader = spec.subheader.unwrap_or(0x5000);
    let netno = spec.netno.unwrap_or(0);
    let plcno = spec.plcno.unwrap_or(0xFF);
    let iomodule = spec.iomodule.unwrap_or(0x03FF);
    let stationno = spec.stationno.unwrap_or(0);
    let dlen = spec.dlen.unwrap_or(12);
    let timer = spec.timer.unwrap_or(16);
    let cmd = spec.cmd.unwrap_or(0x0401);
    let subcmd = spec.subcmd.unwrap_or(0);
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    body.extend_from_slice(&subheader.to_be_bytes());
    body.push(netno);
    body.push(plcno);
    body.extend_from_slice(&iomodule.to_le_bytes());
    body.push(stationno);
    body.extend_from_slice(&dlen.to_le_bytes());
    body.extend_from_slice(&timer.to_le_bytes());
    body.extend_from_slice(&cmd.to_le_bytes());
    body.extend_from_slice(&subcmd.to_le_bytes());
    body.resize(DEFAULT_BODY.len(), 0);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        ctx.dst_mac,
        ctx.l2,
        0x88D1,
        &body,
    ))
}
