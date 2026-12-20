//! Cisco Skinny Client Control Protocol (SCCP) Layer 7 wire packet builder.
//!
//! This module implements [`build_sccp_payload`], which synthesizes deterministic little-endian
//! Cisco Skinny Client Control Protocol (SCCP) messages over TCP port 2000. It prepends the
//! 12-byte Skinny header (`DataLength` `u32` LE covering Message ID plus body, `HeaderVersion`
//! `u32` LE, and `MessageID` `u32` LE) to Standards-compliant Cisco CallManager message bodies
//! including `Register`, `RegisterAck`, `KeepAlive`, `KeepAliveAck`, `OffHook`, `OnHook`,
//! `KeypadButton`, `CallState`, `StartTone`, `StopTone`, `OpenReceiveChannel`, and
//! `OpenReceiveChannelAck`.

use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr};

use crate::ast::*;
use crate::builders::WireContext;

/// Builds a Cisco Skinny Client Control Protocol (SCCP) TCP port 2000 packet payload.
///
/// Syntax mapping: `sccp [register | registerack | keepalive | keepaliveack | offhook | onhook | keypadbutton | callstate | starttone | stoptone | openreceivechannel | openreceivechannelack | msgtype <str>] [version <u32>] [devicename <str>] [line <u32>] [callid <u32>] [state <u32>] [button <u32>] [tone <u32>] [addr <ip>] [mediaport <u16>]`
#[doc(alias = "SCCP")]
#[doc(alias = "SKINNY")]
pub fn build_sccp_payload(_ctx: &WireContext, spec: &SccpSpec, payload_bytes: &[u8]) -> Vec<u8> {
    let norm = spec
        .msg_type
        .unwrap_or("REGISTER")
        .to_ascii_uppercase()
        .replace(['_', '-'], "");
    let header_version = spec.header_version.unwrap_or(0);
    let line = spec.line.unwrap_or(1);
    let call_id = spec.call_id.unwrap_or(100);
    let ip_octets = match spec.addr {
        Some(IpAddr::V4(v4)) => v4.octets(),
        _ => Ipv4Addr::new(192, 0, 2, 1).octets(),
    };

    let (msg_id, body): (u32, Vec<u8>) = match norm.as_str() {
        "KEEPALIVE" => (0x0000, Vec::new()),
        "KEEPALIVEACK" => (0x0100, Vec::new()),
        "REGISTERACK" => {
            let mut body_bytes = Vec::with_capacity(20);
            body_bytes.extend_from_slice(&30u32.to_le_bytes()); // keepAliveInterval
            body_bytes.extend_from_slice(b"M/D/YA\x00\x00"); // dateTemplate[6] + 2B padding
            body_bytes.extend_from_slice(&30u32.to_le_bytes()); // secondaryKeepAliveInterval
            body_bytes.extend_from_slice(&0u32.to_le_bytes()); // maxConferences
            (0x0081, body_bytes)
        }
        "OFFHOOK" => {
            let mut body_bytes = Vec::with_capacity(8);
            body_bytes.extend_from_slice(&line.to_le_bytes());
            body_bytes.extend_from_slice(&call_id.to_le_bytes());
            (0x0006, body_bytes)
        }
        "ONHOOK" => {
            let mut body_bytes = Vec::with_capacity(8);
            body_bytes.extend_from_slice(&line.to_le_bytes());
            body_bytes.extend_from_slice(&call_id.to_le_bytes());
            (0x0007, body_bytes)
        }
        "KEYPADBUTTON" => {
            let mut body_bytes = Vec::with_capacity(12);
            body_bytes.extend_from_slice(&spec.button.unwrap_or(1).to_le_bytes());
            body_bytes.extend_from_slice(&line.to_le_bytes());
            body_bytes.extend_from_slice(&call_id.to_le_bytes());
            (0x0003, body_bytes)
        }
        "CALLSTATE" => {
            let mut body_bytes = Vec::with_capacity(24);
            body_bytes.extend_from_slice(&spec.call_state.unwrap_or(1).to_le_bytes());
            body_bytes.extend_from_slice(&line.to_le_bytes());
            body_bytes.extend_from_slice(&call_id.to_le_bytes());
            body_bytes.extend_from_slice(&0u32.to_le_bytes()); // privacy
            body_bytes.extend_from_slice(&0u32.to_le_bytes()); // precedenceLevel
            body_bytes.extend_from_slice(&0u32.to_le_bytes()); // precedenceDomain
            (0x0111, body_bytes)
        }
        "STARTTONE" => {
            let mut body_bytes = Vec::with_capacity(16);
            body_bytes.extend_from_slice(&spec.tone.unwrap_or(0x21).to_le_bytes());
            body_bytes.extend_from_slice(&0u32.to_le_bytes()); // toneDirection
            body_bytes.extend_from_slice(&line.to_le_bytes());
            body_bytes.extend_from_slice(&call_id.to_le_bytes());
            (0x0082, body_bytes)
        }
        "STOPTONE" => {
            let mut body_bytes = Vec::with_capacity(8);
            body_bytes.extend_from_slice(&line.to_le_bytes());
            body_bytes.extend_from_slice(&call_id.to_le_bytes());
            (0x0083, body_bytes)
        }
        "OPENRECEIVECHANNEL" => {
            let mut body_bytes = alloc::vec![0u8; 92];
            body_bytes[0..4].copy_from_slice(&call_id.to_le_bytes()); // conferenceId
            body_bytes[4..8].copy_from_slice(&1u32.to_le_bytes()); // passThruPartyId
            body_bytes[8..12].copy_from_slice(&20u32.to_le_bytes()); // milliSecondPacketSize
            body_bytes[12..16].copy_from_slice(&4u32.to_le_bytes()); // compressionType (G.711u)
            body_bytes[24..28].copy_from_slice(&call_id.to_le_bytes()); // callReference
            (0x0105, body_bytes)
        }
        "OPENRECEIVECHANNELACK" => {
            let mut body_bytes = Vec::with_capacity(16);
            body_bytes.extend_from_slice(&0u32.to_le_bytes()); // orcStatus = ok
            body_bytes.extend_from_slice(&ip_octets);
            body_bytes
                .extend_from_slice(&u32::from(spec.media_port.unwrap_or(20000)).to_le_bytes());
            body_bytes.extend_from_slice(&call_id.to_le_bytes());
            (0x0022, body_bytes)
        }
        _ => {
            // RegisterMessage (0x0001, 36 bytes body)
            let device = spec.device_name.unwrap_or("SEP001122334455").as_bytes();
            let mut body_bytes = Vec::with_capacity(36);
            let mut name_buf = [0u8; 16];
            let copy_len = device.len().min(15);
            name_buf[..copy_len].copy_from_slice(&device[..copy_len]);
            body_bytes.extend_from_slice(&name_buf);
            body_bytes.extend_from_slice(&0u32.to_le_bytes()); // stationUserId
            body_bytes.extend_from_slice(&line.to_le_bytes()); // stationInstance
            body_bytes.extend_from_slice(&ip_octets);
            body_bytes.extend_from_slice(&7u32.to_le_bytes()); // deviceType = Cisco 7960
            body_bytes.extend_from_slice(&0u32.to_le_bytes()); // maxStreams
            (0x0001, body_bytes)
        }
    };

    let data_len = (4 + body.len()) as u32;
    let mut packet = Vec::with_capacity(12 + body.len() + payload_bytes.len());
    packet.extend_from_slice(&data_len.to_le_bytes());
    packet.extend_from_slice(&header_version.to_le_bytes());
    packet.extend_from_slice(&msg_id.to_le_bytes());
    packet.extend_from_slice(&body);
    if !payload_bytes.is_empty() {
        packet.extend_from_slice(payload_bytes);
    }
    packet
}
