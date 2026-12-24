//! MTConnect Manufacturing Telemetry (`mtconnect`) Layer 7 wire payload builder.
//!
//! Standard: MTConnect Standard v2.x (<https://www.mtconnect.org/specifications>).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::MtconnectSpec;
use crate::builders::WireContext;

/// Default zero-modifier `mtconnect` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x47, 0x45, 0x54, 0x20, 0x2F, 0x63, 0x75, 0x72, 0x72, 0x65, 0x6E, 0x74, 0x20, 0x48, 0x54, 0x54,
    0x50, 0x2F, 0x31, 0x2E, 0x31, 0x0D, 0x0A, 0x48, 0x6F, 0x73, 0x74, 0x3A, 0x20, 0x63, 0x6E, 0x63,
    0x2E, 0x65, 0x78, 0x61, 0x6D, 0x70, 0x6C, 0x65, 0x2E, 0x74, 0x65, 0x73, 0x74, 0x0D, 0x0A, 0x43,
    0x6F, 0x6E, 0x6E, 0x65, 0x63, 0x74, 0x69, 0x6F, 0x6E, 0x3A, 0x20, 0x63, 0x6C, 0x6F, 0x73, 0x65,
    0x0D, 0x0A, 0x0D, 0x0A,
];

/// Unescapes a `.frasm` string modifier value.
fn dec(raw: &str) -> String {
    crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw))
}

/// Returns the HTTP reason phrase for `status`.
fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        500 => "Internal Server Error",
        _ => "Status",
    }
}

/// Builds a `mtconnect` wire payload from `spec` and `payload_bytes`.
pub fn build_mtconnect_payload(
    _ctx: &WireContext<'_>,
    spec: &MtconnectSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == MtconnectSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let method = spec.method.map(dec).unwrap_or_else(|| String::from("GET"));
    let endpoint = spec
        .endpoint
        .map(dec)
        .unwrap_or_else(|| String::from("current"));
    let path = spec.path.map(dec).unwrap_or_default();
    let fromseq = spec.fromseq.unwrap_or(0);
    let count = spec.count.unwrap_or(0);
    let hosthdr = spec
        .hosthdr
        .map(dec)
        .unwrap_or_else(|| String::from("cnc.example.test"));
    let instanceid = spec.instanceid.unwrap_or(0);
    let sender = spec.sender.map(dec).unwrap_or_default();
    let body = spec.body.map(dec).unwrap_or_default();

    let mut http = String::with_capacity(128 + body.len());
    if let Some(status) = spec.status
        && status != 0
    {
        let rendered_body = if !body.is_empty() {
            body
        } else if instanceid != 0 || !sender.is_empty() {
            alloc::format!(
                "<MTConnectStreams><Header instanceId=\"{instanceid}\" sender=\"{sender}\"/></MTConnectStreams>"
            )
        } else {
            String::new()
        };
        let _ = write!(
            http,
            "HTTP/1.1 {status} {}\r\nContent-Type: text/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{rendered_body}",
            reason_phrase(status),
            rendered_body.len()
        );
    } else {
        let mut target = alloc::format!("/{endpoint}");
        let mut sep = '?';
        if !path.is_empty() {
            let _ = write!(target, "{sep}path={path}");
            sep = '&';
        }
        if fromseq != 0 {
            let _ = write!(target, "{sep}from={fromseq}");
            sep = '&';
        }
        if count != 0 {
            let _ = write!(target, "{sep}count={count}");
        }
        let _ = write!(http, "{method} {target} HTTP/1.1\r\nHost: {hosthdr}\r\n");
        if !body.is_empty() {
            let _ = write!(http, "Content-Length: {}\r\n", body.len());
        }
        http.push_str("Connection: close\r\n\r\n");
        http.push_str(&body);
    }

    let mut out = Vec::with_capacity(http.len() + payload_bytes.len());
    out.extend_from_slice(http.as_bytes());
    out.extend_from_slice(payload_bytes);
    out
}
