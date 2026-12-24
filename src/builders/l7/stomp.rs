//! STOMP 1.2 Messaging Protocol (`stomp`) Layer 7 wire payload builder.
//!
//! Standard: STOMP 1.2 Specification (<https://stomp.github.io/stomp-specification-1.2.html>).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::StompSpec;
use crate::builders::WireContext;

/// Default zero-modifier `stomp` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x53, 0x45, 0x4E, 0x44, 0x0A, 0x64, 0x65, 0x73, 0x74, 0x69, 0x6E, 0x61, 0x74, 0x69, 0x6F, 0x6E,
    0x3A, 0x2F, 0x71, 0x75, 0x65, 0x75, 0x65, 0x2F, 0x65, 0x76, 0x65, 0x6E, 0x74, 0x73, 0x0A, 0x63,
    0x6F, 0x6E, 0x74, 0x65, 0x6E, 0x74, 0x2D, 0x74, 0x79, 0x70, 0x65, 0x3A, 0x74, 0x65, 0x78, 0x74,
    0x2F, 0x70, 0x6C, 0x61, 0x69, 0x6E, 0x0A, 0x0A, 0x68, 0x65, 0x6C, 0x6C, 0x6F, 0x00,
];

/// Unescapes a `.frasm` string modifier value.
fn dec(raw: &str) -> String {
    crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw))
}

/// Appends a STOMP header line when `value` is non-empty.
fn push_hdr(out: &mut String, key: &str, value: &str) {
    if !value.is_empty() {
        let _ = writeln!(out, "{key}:{value}");
    }
}

/// Builds a `stomp` wire payload from `spec` and `payload_bytes`.
pub fn build_stomp_payload(
    _ctx: &WireContext<'_>,
    spec: &StompSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == StompSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let command = spec
        .command
        .map(dec)
        .unwrap_or_else(|| String::from("SEND"));
    let destination = spec
        .destination
        .map(dec)
        .unwrap_or_else(|| String::from("/queue/events"));
    let subid = spec.subid.map(dec).unwrap_or_default();
    let ackmode = spec.ackmode.map(dec).unwrap_or_default();
    let msgid = spec.msgid.map(dec).unwrap_or_default();
    let contenttype = spec
        .contenttype
        .map(dec)
        .unwrap_or_else(|| String::from("text/plain"));
    let acceptver = spec.acceptver.map(dec).unwrap_or_default();
    let hosthdr = spec.hosthdr.map(dec).unwrap_or_default();
    let receipt = spec.receipt.map(dec).unwrap_or_default();
    let body = spec.body.map(dec).unwrap_or_else(|| String::from("hello"));

    let mut frame = String::with_capacity(80 + body.len());
    let _ = writeln!(frame, "{command}");
    push_hdr(&mut frame, "destination", &destination);
    push_hdr(&mut frame, "id", &subid);
    push_hdr(&mut frame, "ack", &ackmode);
    push_hdr(&mut frame, "message-id", &msgid);
    push_hdr(&mut frame, "content-type", &contenttype);
    push_hdr(&mut frame, "accept-version", &acceptver);
    push_hdr(&mut frame, "host", &hosthdr);
    push_hdr(&mut frame, "receipt", &receipt);
    frame.push('\n');
    frame.push_str(&body);
    frame.push('\0');

    let mut out = Vec::with_capacity(frame.len() + payload_bytes.len());
    out.extend_from_slice(frame.as_bytes());
    out.extend_from_slice(payload_bytes);
    out
}
