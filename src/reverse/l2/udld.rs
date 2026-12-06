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
    ProtocolDissection, be_u16, escape_fasm_string, is_valid_raw_string_body, sd,
};

/// Quotes a string value using `.frasm` raw string rules when printable ASCII allows.
fn quote_l2_raw(s: &str) -> String {
    if is_valid_raw_string_body(s) {
        s.to_string()
    } else {
        escape_fasm_string(s)
    }
}

/// Decompiles a Cisco `udld` PDU (with or without leading 802.2 LLC/SNAP header) into [`ProtocolDissection`].
pub(crate) fn dissect_udld(b: &[u8]) -> Option<ProtocolDissection> {
    let b = b
        .strip_prefix(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x0C, 0x01, 0x11])
        .or_else(|| b.strip_prefix(&[0x00, 0x00, 0x0C, 0x01, 0x11]))
        .unwrap_or(b);

    if b.len() < 4 || (b[0] >> 5) != 1 {
        return None;
    }

    let op_kw = match b[0] & 0x1F {
        0x01 => "probe",
        0x02 => "echo",
        0x03 => "flush",
        _ => return None,
    };

    let mut device_id: Option<&str> = None;
    let mut port_id: Option<&str> = None;
    let mut pos = 4usize;

    while pos + 4 <= b.len() {
        let tlv_type = be_u16(b, pos);
        let tlv_len = usize::from(be_u16(b, pos + 2));
        if !(1..=8).contains(&tlv_type) || tlv_len < 4 || pos + tlv_len > b.len() {
            break;
        }
        let val = b.get(pos + 4..pos + tlv_len)?;
        match tlv_type {
            0x0001 if device_id.is_none() => {
                if let Ok(s) = core::str::from_utf8(val) {
                    device_id = Some(s);
                }
            }
            0x0002 if port_id.is_none() => {
                if let Ok(s) = core::str::from_utf8(val) {
                    port_id = Some(s);
                }
            }
            _ => {}
        }
        pos += tlv_len;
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

    let residual = b.get(pos..)?.to_vec();
    Some(sd(Protocol::Udld, tokens, residual))
}
