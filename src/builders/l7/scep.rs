//! Simple Certificate Enrollment Protocol (SCEP) (`scep`) Layer 7 wire payload builder.
//!
//! Standard: RFC 8894 (<https://datatracker.ietf.org/doc/html/rfc8894>).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::ScepSpec;
use crate::builders::WireContext;

/// Default zero-modifier `scep` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x47, 0x45, 0x54, 0x20, 0x2F, 0x63, 0x67, 0x69, 0x2D, 0x62, 0x69, 0x6E, 0x2F, 0x70, 0x6B, 0x69,
    0x63, 0x6C, 0x69, 0x65, 0x6E, 0x74, 0x2E, 0x65, 0x78, 0x65, 0x3F, 0x6F, 0x70, 0x65, 0x72, 0x61,
    0x74, 0x69, 0x6F, 0x6E, 0x3D, 0x47, 0x65, 0x74, 0x43, 0x41, 0x43, 0x61, 0x70, 0x73, 0x20, 0x48,
    0x54, 0x54, 0x50, 0x2F, 0x31, 0x2E, 0x31, 0x0D, 0x0A, 0x48, 0x6F, 0x73, 0x74, 0x3A, 0x20, 0x73,
    0x63, 0x65, 0x70, 0x2E, 0x65, 0x78, 0x61, 0x6D, 0x70, 0x6C, 0x65, 0x2E, 0x74, 0x65, 0x73, 0x74,
    0x0D, 0x0A, 0x43, 0x6F, 0x6E, 0x6E, 0x65, 0x63, 0x74, 0x69, 0x6F, 0x6E, 0x3A, 0x20, 0x63, 0x6C,
    0x6F, 0x73, 0x65, 0x0D, 0x0A, 0x0D, 0x0A,
];

/// Unescapes a `.frasm` string modifier value.
fn dec(raw: &str) -> String {
    crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw))
}

/// Maps an HTTP status code to its standard reason phrase.
fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "OK",
    }
}

/// Builds a `scep` wire payload from `spec` and `payload_bytes`.
pub fn build_scep_payload(
    _ctx: &WireContext<'_>,
    spec: &ScepSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == ScepSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let body_bytes = spec.body.as_deref().unwrap_or(&[]);
    let mut http = String::with_capacity(128);
    if let Some(status) = spec.status {
        let ct = spec
            .contenttype
            .map(dec)
            .unwrap_or_else(|| String::from("application/x-pki-message"));
        let _ = write!(
            http,
            "HTTP/1.1 {status} {}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            reason_phrase(status),
            body_bytes.len()
        );
    } else {
        let default_method = if !body_bytes.is_empty() {
            "POST"
        } else {
            "GET"
        };
        let method = spec
            .method
            .map(dec)
            .unwrap_or_else(|| String::from(default_method));
        let op = spec
            .operation
            .map(dec)
            .unwrap_or_else(|| String::from("GetCACaps"));
        let hosthdr = spec
            .hosthdr
            .map(dec)
            .unwrap_or_else(|| String::from("scep.example.test"));
        let _ = write!(http, "{method} /cgi-bin/pkiclient.exe?operation={op}");
        if let Some(msg) = spec.message.map(dec).filter(|m| !m.is_empty()) {
            let _ = write!(http, "&message={msg}");
        }
        let _ = write!(http, " HTTP/1.1\r\nHost: {hosthdr}\r\n");
        let ct = spec.contenttype.map(dec).or_else(|| {
            if !body_bytes.is_empty() {
                Some(String::from("application/x-pki-message"))
            } else {
                None
            }
        });
        if let Some(ct) = ct {
            let _ = write!(http, "Content-Type: {ct}\r\n");
        }
        if !body_bytes.is_empty() {
            let _ = write!(http, "Content-Length: {}\r\n", body_bytes.len());
        }
        http.push_str("Connection: close\r\n\r\n");
    }

    let mut out = Vec::with_capacity(http.len() + body_bytes.len() + payload_bytes.len());
    out.extend_from_slice(http.as_bytes());
    out.extend_from_slice(body_bytes);
    out.extend_from_slice(payload_bytes);
    out
}
