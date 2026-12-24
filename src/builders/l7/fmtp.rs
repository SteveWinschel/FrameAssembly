//! Flight Message Transfer Protocol (FMTP) (`fmtp`) wire payload builder.
//!
//! Standard: EUROCONTROL FMTP v2.0 (TCP `8500`).

use crate::ast::FmtpSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Parses an FMTP message type keyword or numeric byte.
fn parse_msgtype(val: &str) -> u8 {
    match val {
        "operational" => 1,
        "operator" => 2,
        "identification" => 3,
        "system" => 4,
        other => other.parse::<u8>().unwrap_or(4),
    }
}

/// Builds a `fmtp` wire payload from `spec` and `payload_bytes`.
pub fn build_fmtp_payload(
    _ctx: &WireContext<'_>,
    spec: &FmtpSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let version = spec.version.unwrap_or(2);
    let reserved = spec.reserved.unwrap_or(0);
    let msgtype = spec.msgtype.map_or(4, parse_msgtype);

    let body: Vec<u8> = if let Some(h) = spec.hexdata.as_deref().filter(|b| !b.is_empty()) {
        h.to_vec()
    } else if spec.callsign.is_some() || spec.origin.is_some() || spec.dest.is_some() {
        let mut s = alloc::string::String::new();
        if let Some(o) = spec.origin.filter(|v| !v.is_empty()) {
            s.push_str(o);
            s.push(' ');
        }
        if let Some(d) = spec.dest.filter(|v| !v.is_empty()) {
            s.push_str(d);
            s.push(' ');
        }
        if let Some(c) = spec.callsign.filter(|v| !v.is_empty()) {
            s.push_str(c);
        }
        s.into_bytes()
    } else if let Some(sys) = spec.systemid.filter(|&v| v != "heartbeat") {
        match sys {
            "startup" => b"START".to_vec(),
            "shutdown" => b"STOP".to_vec(),
            other => other.as_bytes().to_vec(),
        }
    } else {
        spec.data.unwrap_or("12345").as_bytes().to_vec()
    };

    let auto_len = 5usize.saturating_add(body.len()).min(usize::from(u16::MAX)) as u16;
    let total_len = spec.lengthoverride.filter(|&v| v != 0).unwrap_or(auto_len);

    let mut out = Vec::with_capacity(5 + body.len() + payload_bytes.len());
    out.push(version);
    out.push(reserved);
    out.extend_from_slice(&total_len.to_be_bytes());
    out.push(msgtype);
    out.extend_from_slice(&body);
    out.extend_from_slice(payload_bytes);
    out
}
