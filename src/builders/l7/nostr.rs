//! Nostr Relay Protocol (NIP-01) (`nostr`) Layer 7 wire payload builder.
//!
//! Standard: Nostr NIP-01 (<https://github.com/nostr-protocol/nips/blob/master/01.md>).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::NostrSpec;
use crate::builders::WireContext;

/// Default zero-modifier `nostr` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x5B, 0x22, 0x52, 0x45, 0x51, 0x22, 0x2C, 0x22, 0x73, 0x75, 0x62, 0x31, 0x22, 0x2C, 0x7B, 0x22,
    0x6B, 0x69, 0x6E, 0x64, 0x73, 0x22, 0x3A, 0x5B, 0x31, 0x5D, 0x2C, 0x22, 0x6C, 0x69, 0x6D, 0x69,
    0x74, 0x22, 0x3A, 0x31, 0x30, 0x7D, 0x5D,
];

/// Unescapes a `.frasm` string modifier value.
fn dec(raw: &str) -> String {
    crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw))
}

/// Appends a JSON-escaped double-quoted string literal to `out`.
fn push_json_str(out: &mut String, s: &str) {
    out.push('"');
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
    out.push('"');
}

/// Builds a `nostr` wire payload from `spec` and `payload_bytes`.
pub fn build_nostr_payload(
    _ctx: &WireContext<'_>,
    spec: &NostrSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == NostrSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let msgtype = spec.msgtype.map(dec).unwrap_or_else(|| String::from("REQ"));
    let subid = spec.subid.map(dec).unwrap_or_else(|| String::from("sub1"));
    let eventid = spec.eventid.map(dec).unwrap_or_default();
    let pubkey = spec.pubkey.map(dec).unwrap_or_default();
    let kind = spec.kind.unwrap_or(1);
    let content = spec.content.map(dec).unwrap_or_default();
    let filter = spec
        .filter
        .map(dec)
        .unwrap_or_else(|| String::from("{\"kinds\":[1],\"limit\":10}"));

    let mut json = String::with_capacity(64 + content.len() + filter.len());
    match msgtype.as_str() {
        "CLOSE" | "EOSE" => {
            json.push('[');
            push_json_str(&mut json, &msgtype);
            json.push(',');
            push_json_str(&mut json, &subid);
            json.push(']');
        }
        "NOTICE" => {
            json.push_str("[\"NOTICE\",");
            push_json_str(&mut json, &content);
            json.push(']');
        }
        "OK" => {
            json.push_str("[\"OK\",");
            push_json_str(&mut json, &eventid);
            json.push_str(",true,");
            push_json_str(&mut json, &content);
            json.push(']');
        }
        "EVENT" => {
            json.push_str("[\"EVENT\",");
            if let Some(raw_sub) = spec.subid
                && !raw_sub.is_empty()
            {
                push_json_str(&mut json, &subid);
                json.push(',');
            }
            json.push_str("{\"id\":");
            push_json_str(&mut json, &eventid);
            json.push_str(",\"pubkey\":");
            push_json_str(&mut json, &pubkey);
            let _ = write!(json, ",\"kind\":{kind},\"content\":");
            push_json_str(&mut json, &content);
            json.push_str("}]");
        }
        _ => {
            json.push_str("[\"REQ\",");
            push_json_str(&mut json, &subid);
            json.push(',');
            json.push_str(&filter);
            json.push(']');
        }
    }

    let mut out = Vec::with_capacity(json.len() + payload_bytes.len());
    out.extend_from_slice(json.as_bytes());
    out.extend_from_slice(payload_bytes);
    out
}
