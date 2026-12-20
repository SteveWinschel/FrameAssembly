//! Cisco Dynamic Trunking Protocol (`dtp`, LLC/SNAP PID `0x2004`) Layer 2 PCAP-to-`.frasm` decompiler.
//!
//! This module implements the fuzz-safe PCAP and PCAPNG decompiler for Cisco Dynamic Trunking
//! Protocol (`dtp`, IEEE 802.3 LLC/SNAP `00:00:0C` PID `0x2004`) frames. Strips optional LLC/SNAP
//! encapsulation headers if present, parses Domain (`domain`), Trunk Status (`trunkstatus`),
//! Trunk Type (`trunktype`), and Sender ID (`neighbor`) TLVs, elides defaults, and preserves
//! trailing bytes cleanly in `residual_payload`.

use alloc::string::{String, ToString};
use core::fmt::Write as _;

use crate::ast::Protocol;
use crate::reverse::{
    ProtocolDissection, be_u16, escape_frasm_string, format_mac_lower, is_valid_raw_string_body,
    mac_at, push_hex, sd,
};

/// Quotes a string value using `.frasm` raw string rules when printable ASCII allows.
fn quote_l2_raw(text: &str) -> String {
    if is_valid_raw_string_body(text) {
        text.to_string()
    } else {
        escape_frasm_string(text)
    }
}

/// Decompiles a Cisco `dtp` PDU (with or without leading 802.2 LLC/SNAP header) into [`ProtocolDissection`].
pub(crate) fn dissect_dtp(bytes: &[u8], src_mac: [u8; 6]) -> Option<ProtocolDissection> {
    let bytes = bytes
        .strip_prefix(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x0C, 0x20, 0x04])
        .or_else(|| bytes.strip_prefix(&[0x00, 0x00, 0x0C, 0x20, 0x04]))
        .unwrap_or(bytes);

    if bytes.is_empty() || bytes[0] != 0x01 {
        return None;
    }

    let mut domain: Option<&str> = None;
    let mut trunk_status: Option<u8> = None;
    let mut trunk_type: Option<u8> = None;
    let mut neighbor: Option<[u8; 6]> = None;
    let mut offset = 1usize;

    while offset + 4 <= bytes.len() {
        let tlv_type = be_u16(bytes, offset);
        let tlv_len = usize::from(be_u16(bytes, offset + 2));
        if !(1..=4).contains(&tlv_type) || tlv_len < 4 || offset + tlv_len > bytes.len() {
            break;
        }
        let value = bytes.get(offset + 4..offset + tlv_len)?;
        match tlv_type {
            0x0001 if domain.is_none() => {
                let trimmed = value.strip_suffix(&[0]).unwrap_or(value);
                if let Ok(text) = core::str::from_utf8(trimmed) {
                    domain = Some(text);
                }
            }
            0x0002 if value.len() == 1 && trunk_status.is_none() => {
                trunk_status = Some(value[0]);
            }
            0x0003 if value.len() == 1 && trunk_type.is_none() => {
                trunk_type = Some(value[0]);
            }
            0x0004 if value.len() == 6 && neighbor.is_none() => {
                neighbor = Some(mac_at(value, 0));
            }
            _ => {}
        }
        offset += tlv_len;
    }

    let mut tokens = String::from("dtp");
    if let Some(domain_name) = domain
        && domain_name != "CORP"
    {
        let _ = write!(tokens, " domain \"{}\"", quote_l2_raw(domain_name));
    }
    if let Some(status) = trunk_status {
        push_hex(&mut tokens, "trunkstatus", u64::from(status), 0x81, 2);
    }
    if let Some(kind) = trunk_type {
        push_hex(&mut tokens, "trunktype", u64::from(kind), 0xA5, 2);
    }
    if let Some(neighbor_mac) = neighbor
        && neighbor_mac != src_mac
    {
        let _ = write!(tokens, " neighbor {}", format_mac_lower(neighbor_mac));
    }

    let residual = bytes.get(offset..)?.to_vec();
    Some(sd(Protocol::Dtp, tokens, residual))
}
