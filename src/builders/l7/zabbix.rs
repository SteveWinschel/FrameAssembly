//! Zabbix Agent and Trapper monitoring protocol (`zabbix`) Layer 7 wire packet builder.
//!
//! This module synthesizes deterministic on-the-wire Zabbix `ZBXD\x01` framed monitoring
//! payloads targeting TCP port `10050` (passive Zabbix agent `request` and `response` frames)
//! and TCP port `10051` (Zabbix agent `activechecks` JSON polls and Zabbix trapper `senderdata`
//! JSON metric batches). Each builder invocation computes the exact 8-byte little-endian payload
//! length header required by Wireshark's Zabbix dissector and returns `(payload_bytes, server_port)`
//! so the dispatch layer routes active/trapper modes to port `10051` and passive modes to `10050`.
//!
//! Canonical `.frasm` syntax:
//! `a -> b zabbix [request|response|activechecks|senderdata] [key <str>] [hostname <str>] [value <str>]`

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::*;
use crate::builders::WireContext;

/// Escapes `s` as a valid RFC 8259 JSON string body (without surrounding quotes).
fn escape_json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

/// Decodes FrameAssembly C-style string escapes into a heap string.
fn decode_str_field(s: &str) -> String {
    crate::parser::unescape_string(s).unwrap_or_else(|_| s.to_string())
}

/// Builds a `ZBXD\x01` Zabbix monitoring frame and returns `(payload, default_server_port)`.
///
/// Syntax mapping: `zabbix [request|response|activechecks|senderdata] [key <str>] [hostname <str>] [value <str>]`
#[doc(alias = "ZABBIX")]
#[doc(alias = "10050")]
#[doc(alias = "10051")]
pub fn build_zabbix_payload(
    _ctx: &WireContext,
    spec: &ZabbixSpec,
    payload_bytes: &[u8],
) -> (Vec<u8>, u16) {
    let mode = spec.msg_type.unwrap_or("request");
    let (body, server_port) = match mode {
        "activechecks" => {
            let host = spec
                .hostname
                .map(decode_str_field)
                .unwrap_or_else(|| "Zabbix server".to_string());
            let json = format!(
                "{{\"request\":\"active checks\",\"host\":\"{}\"}}",
                escape_json_str(&host)
            );
            (json.into_bytes(), 10051u16)
        }
        "senderdata" => {
            let host = spec
                .hostname
                .map(decode_str_field)
                .unwrap_or_else(|| "Zabbix server".to_string());
            let key = spec
                .key
                .map(decode_str_field)
                .unwrap_or_else(|| "agent.ping".to_string());
            let value = spec
                .value
                .map(decode_str_field)
                .unwrap_or_else(|| "1".to_string());
            let json = format!(
                "{{\"request\":\"sender data\",\"data\":[{{\"host\":\"{}\",\"key\":\"{}\",\"value\":\"{}\"}}]}}",
                escape_json_str(&host),
                escape_json_str(&key),
                escape_json_str(&value)
            );
            (json.into_bytes(), 10051u16)
        }
        "response" => {
            let val = spec
                .value
                .map(decode_str_field)
                .unwrap_or_else(|| "1".to_string());
            let bytes = if val.starts_with('{') || val.ends_with('\n') {
                val.into_bytes()
            } else {
                format!("{val}\n").into_bytes()
            };
            (bytes, 10050u16)
        }
        _ => {
            let key = spec
                .key
                .map(decode_str_field)
                .unwrap_or_else(|| "agent.ping".to_string());
            let bytes = if key.ends_with('\n') {
                key.into_bytes()
            } else {
                format!("{key}\n").into_bytes()
            };
            (bytes, 10050u16)
        }
    };

    let mut out = Vec::with_capacity(13 + body.len() + payload_bytes.len());
    out.extend_from_slice(b"ZBXD\x01");
    out.extend_from_slice(&(body.len() as u64).to_le_bytes());
    out.extend_from_slice(&body);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    (out, server_port)
}
