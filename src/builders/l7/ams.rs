//! Beckhoff TwinCAT ADS/AMS (`ams`) Layer 7 wire packet builder.
//!
//! This module synthesizes deterministic on-the-wire Beckhoff TwinCAT AMS/TCP (`48898`) packets
//! from [`AmsSpec`]. Each frame begins with the 6-byte AMS/TCP header (`0x0000` reserved, 32-bit
//! little-endian payload length) followed by the 32-byte little-endian AMS header (`TargetNetId`,
//! `TargetPort`, `SenderNetId`, `SenderPort`, `CmdId`, `StateFlags`, `cbData`, `ErrorCode`,
//! `InvokeId`) and the command-specific ADS request or response body.
//!
//! Canonical `.frasm` syntax:
//! `a -> b ams [readdeviceinfo|read|write|readstate|writectrl|readwrite] [response] [targetnetid <str>] [srcnetid <str>] [dstamsport <u16>] [srcamsport <u16>] [indexgroup <u32>] [indexoffset <u32>] [invokeid <u32>]`

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::AmsSpec;
use crate::builders::WireContext;

/// Default 6-octet Target AmsNetId (`10.0.0.2.1.1`).
pub(crate) const DEFAULT_TARGET_NET_ID: [u8; 6] = [10, 0, 0, 2, 1, 1];

/// Default 6-octet Sender AmsNetId (`10.0.0.1.1.1`).
pub(crate) const DEFAULT_SRC_NET_ID: [u8; 6] = [10, 0, 0, 1, 1, 1];

/// Default TwinCAT 3 PLC Runtime 1 target AMS port (`851`).
pub(crate) const DEFAULT_DST_AMS_PORT: u16 = 851;

/// Default sender AMS port (`32905`).
pub(crate) const DEFAULT_SRC_AMS_PORT: u16 = 32905;

/// Default ADS Index Group (`0x4020`, `%M` flag area).
pub(crate) const DEFAULT_INDEX_GROUP: u32 = 0x4020;

/// Decodes C-style escape sequences in a string field, falling back to raw text.
fn decode_str_field(s: &str) -> String {
    crate::parser::unescape_string(s).unwrap_or_else(|_| String::from(s))
}

/// Parses a dotted 6-octet (or 4-octet IPv4 + `.1.1`) AmsNetId string into `[u8; 6]`.
fn parse_ams_net_id(raw: &str, default: [u8; 6]) -> [u8; 6] {
    let decoded = decode_str_field(raw);
    let mut octets = [0u8; 6];
    let mut count = 0usize;
    for part in decoded.trim().split('.') {
        if count >= 6 {
            return default;
        }
        let Ok(v) = part.parse::<u8>() else {
            return default;
        };
        octets[count] = v;
        count += 1;
    }
    if count == 6 {
        octets
    } else if count == 4 {
        [octets[0], octets[1], octets[2], octets[3], 1, 1]
    } else {
        default
    }
}

/// Builds a Beckhoff TwinCAT ADS/AMS TCP payload (`6B` AMS/TCP + `32B` AMS + ADS body).
///
/// Syntax mapping: `ams [readdeviceinfo|read|write|readstate|writectrl|readwrite] [response] [targetnetid <str>] [srcnetid <str>] [dstamsport <u16>] [srcamsport <u16>] [indexgroup <u32>] [indexoffset <u32>] [invokeid <u32>]`
#[doc(alias = "AMS")]
#[doc(alias = "ADS")]
#[doc(alias = "48898")]
pub fn build_ams_payload(
    _ctx: &WireContext<'_>,
    spec: &AmsSpec<'_>,
    payload: &[u8],
) -> Vec<u8> {
    let cmd_name = spec.cmd.unwrap_or("read");
    let cmd_id: u16 = match cmd_name {
        "readdeviceinfo" => 1,
        "write" => 3,
        "readstate" => 4,
        "writectrl" => 5,
        "readwrite" => 9,
        _ => 2,
    };

    let target_net = spec
        .target_net_id
        .map_or(DEFAULT_TARGET_NET_ID, |s| parse_ams_net_id(s, DEFAULT_TARGET_NET_ID));
    let src_net = spec
        .src_net_id
        .map_or(DEFAULT_SRC_NET_ID, |s| parse_ams_net_id(s, DEFAULT_SRC_NET_ID));
    let dst_ams_port = spec.dst_ams_port.unwrap_or(DEFAULT_DST_AMS_PORT);
    let src_ams_port = spec.src_ams_port.unwrap_or(DEFAULT_SRC_AMS_PORT);
    let index_group = spec.index_group.unwrap_or(DEFAULT_INDEX_GROUP);
    let index_offset = spec.index_offset.unwrap_or(0);
    let invoke_id = spec.invoke_id.unwrap_or(1);
    let state_flags: u16 = if spec.is_response { 0x0005 } else { 0x0004 };

    let mut ads_body = Vec::with_capacity(24 + payload.len());
    match (cmd_id, spec.is_response) {
        (1, false) => {
            if !payload.is_empty() {
                ads_body.extend_from_slice(payload);
            }
        }
        (1, true) => {
            ads_body.extend_from_slice(&0u32.to_le_bytes()); // Result = No Error
            ads_body.push(3); // Major version
            ads_body.push(1); // Minor version
            ads_body.extend_from_slice(&4020u16.to_le_bytes()); // Build
            ads_body.extend_from_slice(b"TwinCAT PLC\0\0\0\0\0");
            if !payload.is_empty() {
                ads_body.extend_from_slice(payload);
            }
        }
        (2, false) => {
            ads_body.extend_from_slice(&index_group.to_le_bytes());
            ads_body.extend_from_slice(&index_offset.to_le_bytes());
            ads_body.extend_from_slice(&4u32.to_le_bytes()); // Read length
            if !payload.is_empty() {
                ads_body.extend_from_slice(payload);
            }
        }
        (2, true) | (9, true) => {
            let data = if payload.is_empty() {
                &[0u8; 4][..]
            } else {
                payload
            };
            ads_body.extend_from_slice(&0u32.to_le_bytes()); // Result
            ads_body.extend_from_slice(&(data.len() as u32).to_le_bytes());
            ads_body.extend_from_slice(data);
        }
        (3, false) => {
            let data = if payload.is_empty() {
                &[0u8; 4][..]
            } else {
                payload
            };
            ads_body.extend_from_slice(&index_group.to_le_bytes());
            ads_body.extend_from_slice(&index_offset.to_le_bytes());
            ads_body.extend_from_slice(&(data.len() as u32).to_le_bytes());
            ads_body.extend_from_slice(data);
        }
        (3, true) | (5, true) => {
            ads_body.extend_from_slice(&0u32.to_le_bytes()); // Result
            if !payload.is_empty() {
                ads_body.extend_from_slice(payload);
            }
        }
        (4, false) => {
            if !payload.is_empty() {
                ads_body.extend_from_slice(payload);
            }
        }
        (4, true) => {
            ads_body.extend_from_slice(&0u32.to_le_bytes()); // Result
            ads_body.extend_from_slice(&5u16.to_le_bytes()); // ADS state: RUN
            ads_body.extend_from_slice(&0u16.to_le_bytes()); // Device state
            if !payload.is_empty() {
                ads_body.extend_from_slice(payload);
            }
        }
        (5, false) => {
            ads_body.extend_from_slice(&5u16.to_le_bytes()); // ADS state: RUN
            ads_body.extend_from_slice(&0u16.to_le_bytes()); // Device state
            ads_body.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            if !payload.is_empty() {
                ads_body.extend_from_slice(payload);
            }
        }
        (9, false) => {
            let data = if payload.is_empty() {
                &[0u8; 4][..]
            } else {
                payload
            };
            ads_body.extend_from_slice(&index_group.to_le_bytes());
            ads_body.extend_from_slice(&index_offset.to_le_bytes());
            ads_body.extend_from_slice(&4u32.to_le_bytes()); // Read length
            ads_body.extend_from_slice(&(data.len() as u32).to_le_bytes());
            ads_body.extend_from_slice(data);
        }
        _ => {}
    }

    let ams_len = 32usize.saturating_add(ads_body.len()) as u32;
    let mut out = Vec::with_capacity(6 + 32 + ads_body.len());
    out.extend_from_slice(&0u16.to_le_bytes()); // AMS/TCP reserved
    out.extend_from_slice(&ams_len.to_le_bytes());
    out.extend_from_slice(&target_net);
    out.extend_from_slice(&dst_ams_port.to_le_bytes());
    out.extend_from_slice(&src_net);
    out.extend_from_slice(&src_ams_port.to_le_bytes());
    out.extend_from_slice(&cmd_id.to_le_bytes());
    out.extend_from_slice(&state_flags.to_le_bytes());
    out.extend_from_slice(&(ads_body.len() as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // ErrorCode
    out.extend_from_slice(&invoke_id.to_le_bytes());
    out.extend_from_slice(&ads_body);
    out
}
