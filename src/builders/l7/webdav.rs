//! WebDAV HTTP Extensions (`webdav`) Layer 7 wire payload builder.
//!
//! Standard: RFC 4918 (<https://datatracker.ietf.org/doc/html/rfc4918>).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::WebdavSpec;
use crate::builders::WireContext;

/// Default zero-modifier `webdav` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x50, 0x52, 0x4F, 0x50, 0x46, 0x49, 0x4E, 0x44, 0x20, 0x2F, 0x64, 0x61, 0x76, 0x2F, 0x20, 0x48,
    0x54, 0x54, 0x50, 0x2F, 0x31, 0x2E, 0x31, 0x0D, 0x0A, 0x48, 0x6F, 0x73, 0x74, 0x3A, 0x20, 0x64,
    0x61, 0x76, 0x2E, 0x65, 0x78, 0x61, 0x6D, 0x70, 0x6C, 0x65, 0x2E, 0x74, 0x65, 0x73, 0x74, 0x0D,
    0x0A, 0x44, 0x65, 0x70, 0x74, 0x68, 0x3A, 0x20, 0x31, 0x0D, 0x0A, 0x43, 0x6F, 0x6E, 0x6E, 0x65,
    0x63, 0x74, 0x69, 0x6F, 0x6E, 0x3A, 0x20, 0x63, 0x6C, 0x6F, 0x73, 0x65, 0x0D, 0x0A, 0x0D, 0x0A,
];

/// Unescapes a `.frasm` string modifier value.
fn dec(raw: &str) -> String {
    crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw))
}

/// Returns the HTTP reason phrase for `status`.
fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        207 => "Multi-Status",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        423 => "Locked",
        _ => "Status",
    }
}

/// Builds a `webdav` wire payload from `spec` and `payload_bytes`.
pub fn build_webdav_payload(
    _ctx: &WireContext<'_>,
    spec: &WebdavSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == WebdavSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let method = spec
        .method
        .map(dec)
        .unwrap_or_else(|| String::from("PROPFIND"));
    let uri = spec.uri.map(dec).unwrap_or_else(|| String::from("/dav/"));
    let hosthdr = spec
        .hosthdr
        .map(dec)
        .unwrap_or_else(|| String::from("dav.example.test"));
    let depth = spec.depth.map(dec).unwrap_or_else(|| String::from("1"));
    let destination = spec.destination.map(dec).unwrap_or_default();
    let overwrite = spec.overwrite.map(dec).unwrap_or_default();
    let locktoken = spec.locktoken.map(dec).unwrap_or_default();
    let body = spec.body.map(dec).unwrap_or_default();

    let mut http = String::with_capacity(128 + body.len());
    if let Some(status) = spec.status
        && status != 0
    {
        let _ = write!(
            http,
            "HTTP/1.1 {status} {}\r\nDAV: 1, 2\r\n",
            reason_phrase(status)
        );
        if !locktoken.is_empty() {
            let _ = write!(http, "Lock-Token: {locktoken}\r\n");
        }
        if !body.is_empty() {
            let _ = write!(
                http,
                "Content-Type: application/xml; charset=utf-8\r\nContent-Length: {}\r\n",
                body.len()
            );
        }
        http.push_str("Connection: close\r\n\r\n");
        http.push_str(&body);
    } else {
        let _ = write!(
            http,
            "{method} {uri} HTTP/1.1\r\nHost: {hosthdr}\r\nDepth: {depth}\r\n"
        );
        if !destination.is_empty() {
            let _ = write!(http, "Destination: {destination}\r\n");
        }
        if !overwrite.is_empty() {
            let _ = write!(http, "Overwrite: {overwrite}\r\n");
        }
        if !locktoken.is_empty() {
            let _ = write!(http, "Lock-Token: {locktoken}\r\n");
        }
        if !body.is_empty() {
            let _ = write!(
                http,
                "Content-Type: application/xml; charset=utf-8\r\nContent-Length: {}\r\n",
                body.len()
            );
        }
        http.push_str("Connection: close\r\n\r\n");
        http.push_str(&body);
    }

    let mut out = Vec::with_capacity(http.len() + payload_bytes.len());
    out.extend_from_slice(http.as_bytes());
    out.extend_from_slice(payload_bytes);
    out
}
