//! Server-Based Certificate Validation Protocol (SCVP) (`scvp`) Layer 7 wire payload builder.
//!
//! Standard: RFC 5055 (<https://datatracker.ietf.org/doc/html/rfc5055>).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::ScvpSpec;
use crate::builders::WireContext;

/// Default zero-modifier `scvp` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x50, 0x4F, 0x53, 0x54, 0x20, 0x2F, 0x73, 0x63, 0x76, 0x70, 0x20, 0x48, 0x54, 0x54, 0x50, 0x2F,
    0x31, 0x2E, 0x31, 0x0D, 0x0A, 0x48, 0x6F, 0x73, 0x74, 0x3A, 0x20, 0x73, 0x63, 0x76, 0x70, 0x2E,
    0x65, 0x78, 0x61, 0x6D, 0x70, 0x6C, 0x65, 0x2E, 0x74, 0x65, 0x73, 0x74, 0x0D, 0x0A, 0x43, 0x6F,
    0x6E, 0x74, 0x65, 0x6E, 0x74, 0x2D, 0x54, 0x79, 0x70, 0x65, 0x3A, 0x20, 0x61, 0x70, 0x70, 0x6C,
    0x69, 0x63, 0x61, 0x74, 0x69, 0x6F, 0x6E, 0x2F, 0x73, 0x63, 0x76, 0x70, 0x2D, 0x63, 0x76, 0x2D,
    0x72, 0x65, 0x71, 0x75, 0x65, 0x73, 0x74, 0x0D, 0x0A, 0x43, 0x6F, 0x6E, 0x74, 0x65, 0x6E, 0x74,
    0x2D, 0x4C, 0x65, 0x6E, 0x67, 0x74, 0x68, 0x3A, 0x20, 0x38, 0x0D, 0x0A, 0x43, 0x6F, 0x6E, 0x6E,
    0x65, 0x63, 0x74, 0x69, 0x6F, 0x6E, 0x3A, 0x20, 0x63, 0x6C, 0x6F, 0x73, 0x65, 0x0D, 0x0A, 0x0D,
    0x0A, 0x30, 0x05, 0x02, 0x01, 0x01, 0x02, 0x01, 0x00,
];

/// Default 8-byte DER SCVP body preserved in `DEFAULT_BODY`.
const DEFAULT_REQDER: &[u8] = &[0x30, 0x05, 0x02, 0x01, 0x01, 0x02, 0x01, 0x00];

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

/// Builds a `scvp` wire payload from `spec` and `payload_bytes`.
pub fn build_scvp_payload(
    _ctx: &WireContext<'_>,
    spec: &ScvpSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == ScvpSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let reqder = spec.reqder.as_deref().unwrap_or(DEFAULT_REQDER);
    let mut http = String::with_capacity(140);
    if let Some(status) = spec.status {
        let ct = spec
            .contenttype
            .map(dec)
            .unwrap_or_else(|| String::from("application/scvp-cv-response"));
        let _ = write!(
            http,
            "HTTP/1.1 {status} {}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            reason_phrase(status),
            reqder.len()
        );
    } else {
        let method = spec.method.map(dec).unwrap_or_else(|| String::from("POST"));
        let uri = spec.uri.map(dec).unwrap_or_else(|| String::from("/scvp"));
        let hosthdr = spec
            .hosthdr
            .map(dec)
            .unwrap_or_else(|| String::from("scvp.example.test"));
        let ct = spec
            .contenttype
            .map(dec)
            .unwrap_or_else(|| String::from("application/scvp-cv-request"));
        let _ = write!(
            http,
            "{method} {uri} HTTP/1.1\r\nHost: {hosthdr}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            reqder.len()
        );
    }

    let mut out = Vec::with_capacity(http.len() + reqder.len() + payload_bytes.len());
    out.extend_from_slice(http.as_bytes());
    out.extend_from_slice(reqder);
    out.extend_from_slice(payload_bytes);
    out
}
