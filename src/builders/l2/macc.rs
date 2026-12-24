//! IEEE 802.3 MAC Control (PAUSE) (`macc`) Layer 2 wire builder.
//!
//! Standard: IEEE 802.3 Annex 31B (`EtherType = 0x8808`, opcode `0x0001` PAUSE).

use crate::ast::MaccSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;
use alloc::vec::Vec;

/// Parses a MAC Control opcode keyword or numeric `u16`.
fn parse_opcode(val: &str) -> u16 {
    match val {
        "pause" => 0x0001,
        "gate" => 0x0002,
        "report" => 0x0003,
        "registerreq" => 0x0004,
        "register" => 0x0005,
        "registerack" => 0x0006,
        other => other.parse::<u16>().unwrap_or(0x0001),
    }
}

/// Builds a `macc` Layer 2 Ethernet frame from `spec` and `payload_bytes`.
pub fn build_macc_frame(
    ctx: &WireContext<'_>,
    spec: &MaccSpec<'_>,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let opcode = spec.opcode.map_or(0x0001, parse_opcode);
    let quanta = spec.quanta.unwrap_or(0);
    let padlen = usize::from(spec.padlen.unwrap_or(42).min(42));
    let timestamp = spec.timestamp.unwrap_or(0);
    let grantcount = spec.grantcount.unwrap_or(0);
    let flags = spec.flags.unwrap_or(0);
    let llid = spec.llid.unwrap_or(0);
    let synctime = spec.synctime.unwrap_or(0);
    let echoed = spec.echoed.unwrap_or(0);
    let data = spec.data.as_deref().unwrap_or(&[]);

    let mut body = Vec::with_capacity(4 + padlen + payload_bytes.len());
    body.extend_from_slice(&opcode.to_be_bytes());
    if opcode == 0x0001
        && timestamp == 0
        && grantcount == 0
        && flags == 0
        && llid == 0
        && synctime == 0
        && echoed == 0
        && data.is_empty()
    {
        body.extend_from_slice(&quanta.to_be_bytes());
        body.resize(4 + padlen, 0);
    } else if !data.is_empty() {
        body.extend_from_slice(&quanta.to_be_bytes());
        body.extend_from_slice(data);
        if body.len() < 4 + padlen {
            body.resize(4 + padlen, 0);
        }
    } else {
        // MPCP layout carrying timestamp/grantcount/flags/llid/synctime/echoed.
        body.extend_from_slice(&timestamp.to_be_bytes());
        body.push(grantcount);
        body.push(flags);
        body.extend_from_slice(&llid.to_be_bytes());
        body.extend_from_slice(&synctime.to_be_bytes());
        body.extend_from_slice(&echoed.to_be_bytes());
        body.extend_from_slice(&quanta.to_be_bytes());
        if body.len() < 4 + padlen {
            body.resize(4 + padlen, 0);
        }
    }
    body.extend_from_slice(payload_bytes);

    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        ctx.dst_mac,
        ctx.l2,
        0x8808,
        &body,
    ))
}
