//! Zipkin HTTP v2 JSON Spans (`zipkin`) Layer 7 wire payload builder.
//!
//! Standard: Zipkin API v2 OpenAPI Spec (<https://zipkin.io/zipkin-api/>).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::ZipkinSpec;
use crate::builders::WireContext;

/// Default zero-modifier `zipkin` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x50, 0x4F, 0x53, 0x54, 0x20, 0x2F, 0x61, 0x70, 0x69, 0x2F, 0x76, 0x32, 0x2F, 0x73, 0x70, 0x61,
    0x6E, 0x73, 0x20, 0x48, 0x54, 0x54, 0x50, 0x2F, 0x31, 0x2E, 0x31, 0x0D, 0x0A, 0x48, 0x6F, 0x73,
    0x74, 0x3A, 0x20, 0x7A, 0x69, 0x70, 0x6B, 0x69, 0x6E, 0x2E, 0x65, 0x78, 0x61, 0x6D, 0x70, 0x6C,
    0x65, 0x2E, 0x74, 0x65, 0x73, 0x74, 0x3A, 0x39, 0x34, 0x31, 0x31, 0x0D, 0x0A, 0x43, 0x6F, 0x6E,
    0x74, 0x65, 0x6E, 0x74, 0x2D, 0x54, 0x79, 0x70, 0x65, 0x3A, 0x20, 0x61, 0x70, 0x70, 0x6C, 0x69,
    0x63, 0x61, 0x74, 0x69, 0x6F, 0x6E, 0x2F, 0x6A, 0x73, 0x6F, 0x6E, 0x0D, 0x0A, 0x43, 0x6F, 0x6E,
    0x74, 0x65, 0x6E, 0x74, 0x2D, 0x4C, 0x65, 0x6E, 0x67, 0x74, 0x68, 0x3A, 0x20, 0x36, 0x39, 0x0D,
    0x0A, 0x43, 0x6F, 0x6E, 0x6E, 0x65, 0x63, 0x74, 0x69, 0x6F, 0x6E, 0x3A, 0x20, 0x63, 0x6C, 0x6F,
    0x73, 0x65, 0x0D, 0x0A, 0x0D, 0x0A, 0x5B, 0x7B, 0x22, 0x74, 0x72, 0x61, 0x63, 0x65, 0x49, 0x64,
    0x22, 0x3A, 0x22, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30,
    0x30, 0x30, 0x31, 0x22, 0x2C, 0x22, 0x69, 0x64, 0x22, 0x3A, 0x22, 0x30, 0x30, 0x30, 0x30, 0x30,
    0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x32, 0x22, 0x2C, 0x22, 0x6E, 0x61,
    0x6D, 0x65, 0x22, 0x3A, 0x22, 0x67, 0x65, 0x74, 0x22, 0x7D, 0x5D,
];

/// Unescapes a `.frasm` string modifier value.
fn dec(raw: &str) -> String {
    crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw))
}

/// Maps an HTTP status code to its standard reason phrase.
fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        202 => "Accepted",
        204 => "No Content",
        400 => "Bad Request",
        404 => "Not Found",
        500 => "Internal Server Error",
        _ => "OK",
    }
}

/// Builds a `zipkin` wire payload from `spec` and `payload_bytes`.
pub fn build_zipkin_payload(
    _ctx: &WireContext<'_>,
    spec: &ZipkinSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == ZipkinSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let mut http = String::with_capacity(192);
    if let Some(status) = spec.status {
        let body = spec.body.map(dec).unwrap_or_default();
        let _ = write!(
            http,
            "HTTP/1.1 {status} {}\r\nServer: Zipkin\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            reason_phrase(status),
            body.len()
        );
    } else {
        let method = spec.method.map(dec).unwrap_or_else(|| String::from("POST"));
        let uri = spec
            .uri
            .map(dec)
            .unwrap_or_else(|| String::from("/api/v2/spans"));
        let hosthdr = spec
            .hosthdr
            .map(dec)
            .unwrap_or_else(|| String::from("zipkin.example.test:9411"));
        let json = if let Some(raw) = spec.body.map(dec) {
            raw
        } else {
            let traceid = spec
                .traceid
                .map(dec)
                .unwrap_or_else(|| String::from("0000000000000001"));
            let spanid = spec
                .spanid
                .map(dec)
                .unwrap_or_else(|| String::from("0000000000000002"));
            let name = spec
                .spanname
                .map(dec)
                .unwrap_or_else(|| String::from("get"));
            let mut j = String::with_capacity(96);
            let _ = write!(j, "[{{\"traceId\":\"{traceid}\",\"id\":\"{spanid}\"");
            if let Some(pid) = spec.parentid.map(dec).filter(|s| !s.is_empty()) {
                let _ = write!(j, ",\"parentId\":\"{pid}\"");
            }
            let _ = write!(j, ",\"name\":\"{name}\"");
            if let Some(svc) = spec.service.map(dec).filter(|s| !s.is_empty()) {
                let _ = write!(j, ",\"localEndpoint\":{{\"serviceName\":\"{svc}\"}}");
            }
            j.push_str("}]");
            j
        };
        let _ = write!(
            http,
            "{method} {uri} HTTP/1.1\r\nHost: {hosthdr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json}",
            json.len()
        );
    }

    let mut out = Vec::with_capacity(http.len() + payload_bytes.len());
    out.extend_from_slice(http.as_bytes());
    out.extend_from_slice(payload_bytes);
    out
}
