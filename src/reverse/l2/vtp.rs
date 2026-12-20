//! Cisco VLAN Trunking Protocol (`vtp`, LLC/SNAP PID `0x2003`) Layer 2 PCAP-to-`.frasm` decompiler.
//!
//! This module implements the fuzz-safe PCAP and PCAPNG decompiler for Cisco VLAN Trunking
//! Protocol (`vtp`, IEEE 802.3 LLC/SNAP `00:00:0C` PID `0x2003`) frames. Strips optional
//! LLC/SNAP headers if present, extracts message code (`summaryadv`, `subsetadv`, `advreq`,
//! `join`), 32-byte padded Management Domain (`domain`), and `revision` number while preserving
//! trailing bytes cleanly in `residual_payload`.

use alloc::string::{String, ToString};
use core::fmt::Write as _;

use crate::ast::Protocol;
use crate::reverse::{
    ProtocolDissection, be_u32, escape_frasm_string, is_valid_raw_string_body, push_if, sd,
};

/// Quotes a string value using `.frasm` raw string rules when printable ASCII allows.
fn quote_l2_raw(text: &str) -> String {
    if is_valid_raw_string_body(text) {
        text.to_string()
    } else {
        escape_frasm_string(text)
    }
}

/// Decompiles a Cisco `vtp` PDU (with or without leading 802.2 LLC/SNAP header) into [`ProtocolDissection`].
pub(crate) fn dissect_vtp(
    bytes: &[u8],
    src_ip_out: &mut Option<core::net::IpAddr>,
) -> Option<ProtocolDissection> {
    let bytes = bytes
        .strip_prefix(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x0C, 0x20, 0x03])
        .or_else(|| bytes.strip_prefix(&[0x00, 0x00, 0x0C, 0x20, 0x03]))
        .unwrap_or(bytes);

    if bytes.len() < 40 || !matches!(bytes[0], 1..=3) {
        return None;
    }

    let (code_kw, min_len): (&str, usize) = match bytes[1] {
        0x01 => ("summaryadv", 72),
        0x02 => ("subsetadv", 40),
        0x03 => ("advreq", 40),
        0x04 => ("join", 168),
        _ => return None,
    };
    if bytes.len() < min_len {
        return None;
    }

    let domain_len = usize::from(bytes[3]).min(32);
    let domain = core::str::from_utf8(bytes.get(4..4 + domain_len)?).ok()?;

    let mut tokens = String::from("vtp");
    if code_kw != "summaryadv" {
        tokens.push(' ');
        tokens.push_str(code_kw);
    }
    if domain != "CORP" {
        let _ = write!(tokens, " domain \"{}\"", quote_l2_raw(domain));
    }
    if matches!(bytes[1], 0x01..=0x03) {
        let revision = be_u32(bytes, 36);
        push_if(&mut tokens, "revision", revision, 1);
    }
    if bytes[1] == 0x01
        && let Some(ip_slice) = bytes.get(40..44)
        && ip_slice != [10, 0, 0, 1]
    {
        let v4 = core::net::Ipv4Addr::new(ip_slice[0], ip_slice[1], ip_slice[2], ip_slice[3]);
        if !v4.is_unspecified() && !v4.is_multicast() && !v4.is_broadcast() {
            *src_ip_out = Some(core::net::IpAddr::V4(v4));
        }
    }

    let residual = bytes.get(min_len..)?.to_vec();
    Some(sd(Protocol::Vtp, tokens, residual))
}
