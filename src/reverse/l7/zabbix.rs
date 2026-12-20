//! Zabbix Agent and Trapper monitoring protocol (`zabbix`) Layer 7 PCAP-to-`.frasm` decompiler.
//!
//! This module implements the fuzz-safe reverse dissector for Zabbix `ZBXD\x01` monitoring traffic
//! across passive check TCP port `10050` (`request` and `response`) and active check / trapper
//! TCP port `10051` (`activechecks` and `senderdata`). It decodes 8-byte little-endian payload
//! lengths safely with checked arithmetic, parses active-check and sender-data JSON objects,
//! preserves residual bytes if trailing TCP data follows a ZBXD frame, and maintains universal
//! L4 carrier compatibility across TCP, UDP, and SCTP.

use alloc::string::String;

use crate::ast::{Protocol, TransportProto};
use crate::reverse::{ProtocolDissection, sd_tp};

use super::push_str_mod;

/// Checks whether `payload` begins with a complete Zabbix `ZBXD\x01` frame header and bounded body.
pub(crate) fn is_zabbix_signature(payload: &[u8]) -> bool {
    let Some(hdr) = payload.get(..13) else {
        return false;
    };
    if &hdr[..5] != b"ZBXD\x01" {
        return false;
    }
    let Ok(len_arr) = <[u8; 8]>::try_from(&hdr[5..13]) else {
        return false;
    };
    let Ok(body_len) = usize::try_from(u64::from_le_bytes(len_arr)) else {
        return false;
    };
    body_len > 0
        && 13usize
            .checked_add(body_len)
            .is_some_and(|end| end <= payload.len())
}

/// Parses an RFC 8259 JSON string value starting at the opening `"` and returning `(rest, decoded)`.
fn parse_json_str(input: &str) -> Option<(&str, String)> {
    let mut rest = input.strip_prefix('"')?;
    let mut out = String::new();
    while !rest.is_empty() {
        let ch = rest.chars().next()?;
        rest = &rest[ch.len_utf8()..];
        match ch {
            '"' => return Some((rest, out)),
            '\\' => {
                let esc = rest.chars().next()?;
                rest = &rest[esc.len_utf8()..];
                match esc {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    '/' => out.push('/'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    'b' => out.push('\u{0008}'),
                    'f' => out.push('\u{000C}'),
                    'u' => {
                        let hex = rest.get(..4)?;
                        rest = &rest[4..];
                        let code = u32::from_str_radix(hex, 16).ok()?;
                        out.push(char::from_u32(code)?);
                    }
                    _ => return None,
                }
            }
            c if (c as u32) < 0x20 => return None,
            c => out.push(c),
        }
    }
    None
}

/// Attempts to parse Zabbix `activechecks` JSON (`{"request":"active checks","host":"<h>"}`).
fn parse_active_checks_json(text: &str) -> Option<String> {
    let after_prefix = text.strip_prefix("{\"request\":\"active checks\",\"host\":")?;
    let (tail, host) = parse_json_str(after_prefix)?;
    if tail == "}" { Some(host) } else { None }
}

/// Attempts to parse Zabbix `senderdata` JSON (`{"request":"sender data","data":[{"host":...,"key":...,"value":...}]}`).
fn parse_sender_data_json(text: &str) -> Option<(String, String, String)> {
    let r1 = text.strip_prefix("{\"request\":\"sender data\",\"data\":[{\"host\":")?;
    let (r2, host) = parse_json_str(r1)?;
    let r3 = r2.strip_prefix(",\"key\":")?;
    let (r4, key) = parse_json_str(r3)?;
    let r5 = r4.strip_prefix(",\"value\":")?;
    let (tail, value) = parse_json_str(r5)?;
    if tail == "}]}" {
        Some((host, key, value))
    } else {
        None
    }
}

/// Dissects a Zabbix `ZBXD\x01` monitoring frame into canonical `.frasm` tokens.
pub(crate) fn dissect_zabbix(
    transport: TransportProto,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Option<ProtocolDissection> {
    if !is_zabbix_signature(payload) {
        return None;
    }
    let hdr = payload.get(..13)?;
    let len_arr = <[u8; 8]>::try_from(&hdr[5..13]).ok()?;
    let body_len = usize::try_from(u64::from_le_bytes(len_arr)).ok()?;
    let end = 13usize.checked_add(body_len)?;
    let body = payload.get(13..end)?;
    let residual = payload.get(end..)?.to_vec();
    let text = core::str::from_utf8(body).ok()?;

    let explicit_transport = if transport.is_universal_carrier() {
        Some(transport)
    } else if transport == TransportProto::Tcp {
        None
    } else {
        return None;
    };

    let mut tokens = String::from("zabbix");
    if let Some(host) = parse_active_checks_json(text) {
        tokens.push_str(" activechecks");
        if host != "Zabbix server" {
            push_str_mod(&mut tokens, "hostname", &host);
        }
        return Some(sd_tp(
            Protocol::Zabbix,
            tokens,
            residual,
            explicit_transport,
        ));
    }
    if let Some((host, key, value)) = parse_sender_data_json(text) {
        tokens.push_str(" senderdata");
        if host != "Zabbix server" {
            push_str_mod(&mut tokens, "hostname", &host);
        }
        if key != "agent.ping" {
            push_str_mod(&mut tokens, "key", &key);
        }
        if value != "1" {
            push_str_mod(&mut tokens, "value", &value);
        }
        return Some(sd_tp(
            Protocol::Zabbix,
            tokens,
            residual,
            explicit_transport,
        ));
    }

    if text.starts_with('{') {
        if !text.ends_with('\n') && text.starts_with("{\"response\":") {
            tokens.push_str(" response");
            push_str_mod(&mut tokens, "value", text);
            return Some(sd_tp(
                Protocol::Zabbix,
                tokens,
                residual,
                explicit_transport,
            ));
        }
        return None;
    }

    let stripped = text.strip_suffix('\n')?;
    if stripped.ends_with('\n') {
        return None;
    }
    let is_response_frame = (src_port == 10050 && dst_port != 10050)
        || stripped == "1"
        || stripped == "0"
        || stripped.starts_with("ZBX_");
    if is_response_frame {
        tokens.push_str(" response");
        if stripped != "1" {
            push_str_mod(&mut tokens, "value", stripped);
        }
    } else {
        tokens.push_str(" request");
        if stripped != "agent.ping" {
            push_str_mod(&mut tokens, "key", stripped);
        }
    }

    Some(sd_tp(
        Protocol::Zabbix,
        tokens,
        residual,
        explicit_transport,
    ))
}
