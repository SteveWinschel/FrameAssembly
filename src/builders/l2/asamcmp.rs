//! ASAM Capture Module Protocol (CMP) (`asamcmp`) Layer 2 wire builder.
//!
//! Standard: ASAM CMP v1.0 (`EtherType = 0x99FE`).

use crate::ast::AsamcmpSpec;
use crate::builders::WireContext;
use crate::error::CompilerError;
use alloc::vec::Vec;

/// Default zero-modifier `asamcmp` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x01, 0x00, 0x00, 0x01, 0x01, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Parses an ASAM CMP message type keyword or numeric byte.
fn parse_msgtype(val: &str) -> u8 {
    match val {
        "data" => 1,
        "control" => 2,
        "status" => 3,
        "reserved" => 4,
        other => other.parse::<u8>().unwrap_or(1),
    }
}

/// Parses an ASAM CMP data payload type keyword or numeric byte.
fn parse_payload_type(val: &str) -> u8 {
    match val {
        "can" => 0,
        "canfd" => 1,
        "lin" => 2,
        "flexray" => 3,
        "ethernet" => 4,
        "analog" => 5,
        "uart" => 6,
        other => other.parse::<u8>().unwrap_or(0),
    }
}

/// Builds an `asamcmp` Layer 2 Ethernet frame from `spec` and `payload_bytes`.
pub fn build_asamcmp_frame(
    ctx: &WireContext<'_>,
    spec: &AsamcmpSpec<'_>,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, CompilerError> {
    if *spec == AsamcmpSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return Ok(crate::packet::build_ethernet_and_l2(
            ctx.src_mac,
            ctx.dst_mac,
            ctx.l2,
            0x99FE,
            &body,
        ));
    }

    let version = spec.version.unwrap_or(1);
    let deviceid = spec.deviceid.unwrap_or(1);
    let msgtype = spec.msgtype.map_or(1, parse_msgtype);
    let streamid = spec.streamid.unwrap_or(1);
    let seqno = spec.seqno.unwrap_or(1);
    let timestamp = spec.timestamp.unwrap_or(0);
    let interfaceid = spec.interfaceid.unwrap_or(1);
    let msgpayloadtype = spec.msgpayloadtype.map_or(0, parse_payload_type);
    let vendorid = spec.vendorid.unwrap_or(0);
    let flags = spec.flags.unwrap_or(0);
    let data = spec.data.as_deref().unwrap_or(&[]);

    // 8B common header + 32B data message header/fixed body (matches 40B DEFAULT_BODY layout).
    let mut body = Vec::with_capacity(40 + data.len() + payload_bytes.len());
    body.push(version);
    body.push(0x00);
    body.extend_from_slice(&deviceid.to_be_bytes());
    body.push(msgtype);
    body.push(streamid);
    body.extend_from_slice(&seqno.to_be_bytes());
    // Data message header bytes [8..40]
    body.extend_from_slice(&timestamp.to_be_bytes());
    body.extend_from_slice(&interfaceid.to_be_bytes());
    body.extend_from_slice(&vendorid.to_be_bytes());
    body.extend_from_slice(&flags.to_be_bytes());
    body.push(msgpayloadtype);
    body.extend_from_slice(&(data.len() as u16).to_be_bytes());
    body.resize(40, 0);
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
