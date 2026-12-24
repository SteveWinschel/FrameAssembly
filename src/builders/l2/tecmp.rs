//! Technica Engineering Capture Module Protocol (TECMP) (`tecmp`) Layer 2 wire builder.
//!
//! Standard: Technica Engineering TECMP v1.7+ (`EtherType = 0x99FE`).

use crate::ast::TecmpSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;
use alloc::vec::Vec;

/// Default captured CAN payload bytes (`11223344`).
const DEFAULT_DATA: &[u8] = &[0x11, 0x22, 0x33, 0x44];

/// Parses a TECMP message type keyword or numeric byte.
fn parse_msgtype(val: &str) -> u8 {
    match val {
        "ctrl" => 0x00,
        "statuscm" => 0x01,
        "statusbus" => 0x02,
        "logstream" => 0x03,
        "config" => 0x04,
        "replay" => 0x0A,
        other => other.parse::<u8>().unwrap_or(0x03),
    }
}

/// Parses a TECMP captured bus data type keyword or numeric `u16`.
fn parse_datatype(val: &str) -> u16 {
    match val {
        "can" => 0x0002,
        "canfd" => 0x0003,
        "lin" => 0x0004,
        "flexray" => 0x0008,
        "eth" => 0x0080,
        "analog" => 0x0100,
        "uart" => 0x0200,
        "i2c" => 0x0400,
        "spi" => 0x0800,
        other => other.parse::<u16>().unwrap_or(0x0002),
    }
}

/// Builds a `tecmp` Layer 2 Ethernet frame from `spec` and `payload_bytes`.
pub fn build_tecmp_frame(
    ctx: &WireContext<'_>,
    spec: &TecmpSpec<'_>,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    let deviceid = spec.deviceid.unwrap_or(1);
    let counter = spec.counter.unwrap_or(1);
    let version = spec.version.unwrap_or(3);
    let msgtype = spec.msgtype.map_or(0x03, parse_msgtype);
    let datatype = spec.datatype.map_or(0x0002, parse_datatype);
    let devflags = spec.devflags.unwrap_or(1);
    let interfaceid = spec.interfaceid.unwrap_or(1);
    let timestamp = spec.timestamp.unwrap_or(1_700_000_000_000_000_000);
    let dataflags = spec.dataflags.unwrap_or(0);
    let canid = spec.canid.unwrap_or(0x123);
    let data = spec.data.as_deref().unwrap_or(DEFAULT_DATA);
    let entry_len = (5usize.saturating_add(data.len())).min(usize::from(u16::MAX)) as u16;

    let mut body = Vec::with_capacity(33 + data.len() + payload_bytes.len());
    body.extend_from_slice(&deviceid.to_be_bytes());
    body.extend_from_slice(&counter.to_be_bytes());
    body.push(version);
    body.push(msgtype);
    body.extend_from_slice(&datatype.to_be_bytes());
    body.extend_from_slice(&0u16.to_be_bytes());
    body.extend_from_slice(&devflags.to_be_bytes());
    body.extend_from_slice(&interfaceid.to_be_bytes());
    body.extend_from_slice(&timestamp.to_be_bytes());
    body.extend_from_slice(&entry_len.to_be_bytes());
    body.extend_from_slice(&dataflags.to_be_bytes());
    body.extend_from_slice(&canid.to_be_bytes());
    body.push(data.len().min(usize::from(u8::MAX)) as u8);
    body.extend_from_slice(data);
    body.extend_from_slice(payload_bytes);

    Ok(crate::packet::build_ethernet_and_l2(
        ctx.src_mac,
        ctx.dst_mac,
        ctx.l2,
        0x99FE,
        &body,
    ))
}
