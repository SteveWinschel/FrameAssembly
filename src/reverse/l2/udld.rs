//! Cisco UniDirectional Link Detection (`udld`, RFC 5171) Layer 2 PCAP-to-`.frasm` decompiler.
//!
//! This module implements the fuzz-safe PCAP and PCAPNG decompiler for Cisco UDLD (`udld`,
//! IEEE 802.3 LLC/SNAP `00:00:0C` PID `0x0111`) frames. Strips optional LLC/SNAP encapsulation
//! headers if present, extracts opcode (`probe`, `echo`, `flush`), Device ID (`deviceid`), and
//! Port ID (`portid`) TLVs, elides defaults, and preserves trailing bytes in `residual_payload`.

use alloc::string::{String, ToString};
use core::fmt::Write as _;

use crate::ast::Protocol;
use crate::reverse::{
    ProtocolDissection, be_u16, escape_frasm_string, is_valid_raw_string_body, sd,
};

/// Quotes a string value using `.frasm` raw string rules when printable ASCII allows.
fn quote_l2_raw(text: &str) -> String {
    if is_valid_raw_string_body(text) {
        text.to_string()
    } else {
        escape_frasm_string(text)
    }
}

/// Decompiles a Cisco `udld` PDU (with or without leading 802.2 LLC/SNAP header) into [`ProtocolDissection`].
pub(crate) fn dissect_udld(bytes: &[u8]) -> Option<ProtocolDissection> {
    let bytes = bytes
        .strip_prefix(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x0C, 0x01, 0x11])
        .or_else(|| bytes.strip_prefix(&[0x00, 0x00, 0x0C, 0x01, 0x11]))
        .unwrap_or(bytes);

    if bytes.len() < 4 || (bytes[0] >> 5) != 1 {
        return None;
    }

    let op_kw = match bytes[0] & 0x1F {
        0x01 => "probe",
        0x02 => "echo",
        0x03 => "flush",
        _ => return None,
    };

    let mut device_id: Option<&str> = None;
    let mut port_id: Option<&str> = None;
    let mut offset = 4usize;

    while offset + 4 <= bytes.len() {
        let tlv_type = be_u16(bytes, offset);
        let tlv_len = usize::from(be_u16(bytes, offset + 2));
        if !(1..=8).contains(&tlv_type) || tlv_len < 4 || offset + tlv_len > bytes.len() {
            break;
        }
        let value = bytes.get(offset + 4..offset + tlv_len)?;
        match tlv_type {
            0x0001 if device_id.is_none() => {
                if let Ok(text) = core::str::from_utf8(value) {
                    device_id = Some(text);
                }
            }
            0x0002 if port_id.is_none() => {
                if let Ok(text) = core::str::from_utf8(value) {
                    port_id = Some(text);
                }
            }
            _ => {}
        }
        offset += tlv_len;
    }

    let mut tokens = String::from("udld");
    if op_kw != "probe" {
        tokens.push(' ');
        tokens.push_str(op_kw);
    }
    if let Some(dev) = device_id
        && dev != "switch1"
    {
        let _ = write!(tokens, " deviceid \"{}\"", quote_l2_raw(dev));
    }
    if let Some(port) = port_id
        && port != "GigabitEthernet0/1"
    {
        let _ = write!(tokens, " portid \"{}\"", quote_l2_raw(port));
    }

    let residual = bytes.get(offset..)?.to_vec();
    Some(sd(Protocol::Udld, tokens, residual))
}
