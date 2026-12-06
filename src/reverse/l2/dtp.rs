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
    ProtocolDissection, be_u16, escape_fasm_string, format_mac_lower, is_valid_raw_string_body,
    mac_at, push_hex, sd,
};

/// Quotes a string value using `.frasm` raw string rules when printable ASCII allows.
fn quote_l2_raw(s: &str) -> String {
    if is_valid_raw_string_body(s) {
        s.to_string()
    } else {
        escape_fasm_string(s)
    }
}

/// Decompiles a Cisco `dtp` PDU (with or without leading 802.2 LLC/SNAP header) into [`ProtocolDissection`].
pub(crate) fn dissect_dtp(b: &[u8], src_mac: [u8; 6]) -> Option<ProtocolDissection> {
    let b = b
        .strip_prefix(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x0C, 0x20, 0x04])
        .or_else(|| b.strip_prefix(&[0x00, 0x00, 0x0C, 0x20, 0x04]))
        .unwrap_or(b);

    if b.is_empty() || b[0] != 0x01 {
        return None;
    }

    let mut domain: Option<&str> = None;
    let mut trunk_status: Option<u8> = None;
    let mut trunk_type: Option<u8> = None;
    let mut neighbor: Option<[u8; 6]> = None;
    let mut pos = 1usize;

    while pos + 4 <= b.len() {
        let tlv_type = be_u16(b, pos);
        let tlv_len = usize::from(be_u16(b, pos + 2));
        if !(1..=4).contains(&tlv_type) || tlv_len < 4 || pos + tlv_len > b.len() {
            break;
        }
        let val = b.get(pos + 4..pos + tlv_len)?;
        match tlv_type {
            0x0001 if domain.is_none() => {
                let trimmed = val.strip_suffix(&[0]).unwrap_or(val);
                if let Ok(s) = core::str::from_utf8(trimmed) {
                    domain = Some(s);
                }
            }
            0x0002 if val.len() == 1 && trunk_status.is_none() => {
                trunk_status = Some(val[0]);
            }
            0x0003 if val.len() == 1 && trunk_type.is_none() => {
                trunk_type = Some(val[0]);
            }
            0x0004 if val.len() == 6 && neighbor.is_none() => {
                neighbor = Some(mac_at(val, 0));
            }
            _ => {}
        }
        pos += tlv_len;
    }

    let mut tokens = String::from("dtp");
    if let Some(dom) = domain
        && dom != "CORP"
    {
        let _ = write!(tokens, " domain \"{}\"", quote_l2_raw(dom));
    }
    if let Some(ts) = trunk_status {
        push_hex(&mut tokens, "trunkstatus", u64::from(ts), 0x81, 2);
    }
    if let Some(tt) = trunk_type {
        push_hex(&mut tokens, "trunktype", u64::from(tt), 0xA5, 2);
    }
    if let Some(nbr) = neighbor
        && nbr != src_mac
    {
        let _ = write!(tokens, " neighbor {}", format_mac_lower(nbr));
    }

    let residual = b.get(pos..)?.to_vec();
    Some(sd(Protocol::Dtp, tokens, residual))
}
