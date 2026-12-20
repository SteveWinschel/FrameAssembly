//! Link Layer Discovery Protocol (LLDP, IEEE 802.1AB) Layer 2 PCAP-to-`.frasm` decompiler.
//!
//! This module implements the fuzz-safe PCAP and PCAPNG decompiler for IEEE 802.1AB Link Layer
//! Discovery Protocol (`lldp`, EtherType `0x88CC`) frames in FrameAssembly. It walks the TLV chain
//! to extract Chassis ID (`chassisid`), Port ID (`portid`), Time-to-Live (`ttl`), System Name
//! (`sysname`), and System Description (`sysdesc`) attributes while preserving unknown or
//! vendor-specific TLVs in the residual payload slice.

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::Protocol;
use crate::reverse::{
    ProtocolDissection, be_u16, escape_frasm_string, format_mac_lower, ipv4_at, ipv6_at,
    is_valid_raw_string_body, mac_at, push_if, sd,
};

/// Formats an L2 string value for `parse_raw_string_lit`, escaping only when required by the lexer.
fn quote_l2_raw(text: &str) -> String {
    if is_valid_raw_string_body(text) {
        text.to_string()
    } else {
        escape_frasm_string(text)
    }
}

/// Decompiles an IEEE 802.1AB `lldp` frame (`0x88CC`) into a [`ProtocolDissection`].
pub(crate) fn dissect_lldp(bytes: &[u8], src_mac: [u8; 6]) -> ProtocolDissection {
    let bytes = bytes.strip_suffix(&[0, 0]).unwrap_or(bytes);
    let mut tokens = String::from("lldp");
    let mut offset = 0usize;
    let mut residual = Vec::new();
    while offset + 2 <= bytes.len() {
        let header = be_u16(bytes, offset);
        let (tlv_type, tlv_len) = (header >> 9, (header & 0x01FF) as usize);
        offset += 2;
        if tlv_type == 0 && tlv_len == 0 {
            residual.extend_from_slice(&[0, 0]);
            residual.extend_from_slice(&bytes[offset..]);
            break;
        }
        if offset + tlv_len > bytes.len() {
            residual.extend_from_slice(&bytes[offset - 2..]);
            break;
        }
        let value = &bytes[offset..offset + tlv_len];
        offset += tlv_len;
        match tlv_type {
            1 if !value.is_empty() => {
                let is_default_mac =
                    value.len() == 7 && value[0] == 4 && mac_at(&value[1..], 0) == src_mac;
                if !is_default_mac {
                    let chassis_id = if value[0] == 4 && value.len() == 7 {
                        format_mac_lower(mac_at(&value[1..], 0))
                    } else {
                        core::str::from_utf8(&value[1..]).unwrap_or("").to_string()
                    };
                    if !chassis_id.is_empty() {
                        let _ = write!(tokens, " chassisid \"{}\"", quote_l2_raw(&chassis_id));
                    }
                }
            }
            2 if !value.is_empty() => {
                if let Ok(port_id) = core::str::from_utf8(&value[1..])
                    && port_id != "eth0"
                {
                    let _ = write!(tokens, " portid \"{}\"", quote_l2_raw(port_id));
                }
            }
            3 if value.len() == 2 => push_if(&mut tokens, "ttl", be_u16(value, 0), 120),
            5 | 6 => {
                if let Ok(text) = core::str::from_utf8(value) {
                    let _ = write!(
                        tokens,
                        " {} \"{}\"",
                        if tlv_type == 5 { "sysname" } else { "sysdesc" },
                        quote_l2_raw(text)
                    );
                }
            }
            8 if value.len() == 12
                && value[0] == 5
                && value[1] == 1
                && value[6..] == [2, 0, 0, 0, 1, 0] =>
            {
                let _ = write!(tokens, " addr {}", ipv4_at(value, 2));
            }
            8 if value.len() == 24
                && value[0] == 17
                && value[1] == 2
                && value[18..] == [2, 0, 0, 0, 1, 0] =>
            {
                let _ = write!(tokens, " addr {}", ipv6_at(value, 2));
            }
            _ => {
                residual.extend_from_slice(&header.to_be_bytes());
                residual.extend_from_slice(value);
            }
        }
    }
    if offset < bytes.len() && residual.is_empty() {
        residual.extend_from_slice(&bytes[offset..]);
    }
    sd(Protocol::Lldp, tokens, residual)
}
