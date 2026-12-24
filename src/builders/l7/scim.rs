//! SCIM 2.0 Identity Provisioning (`scim`) Layer 7 wire payload builder.
//!
//! Standard: RFC 7644 (<https://datatracker.ietf.org/doc/html/rfc7644>).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::ScimSpec;
use crate::builders::WireContext;

/// Default zero-modifier `scim` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x47, 0x45, 0x54, 0x20, 0x2F, 0x73, 0x63, 0x69, 0x6D, 0x2F, 0x76, 0x32, 0x2F, 0x55, 0x73, 0x65,
    0x72, 0x73, 0x20, 0x48, 0x54, 0x54, 0x50, 0x2F, 0x31, 0x2E, 0x31, 0x0D, 0x0A, 0x48, 0x6F, 0x73,
    0x74, 0x3A, 0x20, 0x69, 0x64, 0x70, 0x2E, 0x65, 0x78, 0x61, 0x6D, 0x70, 0x6C, 0x65, 0x2E, 0x74,
    0x65, 0x73, 0x74, 0x0D, 0x0A, 0x41, 0x63, 0x63, 0x65, 0x70, 0x74, 0x3A, 0x20, 0x61, 0x70, 0x70,
    0x6C, 0x69, 0x63, 0x61, 0x74, 0x69, 0x6F, 0x6E, 0x2F, 0x73, 0x63, 0x69, 0x6D, 0x2B, 0x6A, 0x73,
    0x6F, 0x6E, 0x0D, 0x0A, 0x43, 0x6F, 0x6E, 0x6E, 0x65, 0x63, 0x74, 0x69, 0x6F, 0x6E, 0x3A, 0x20,
    0x63, 0x6C, 0x6F, 0x73, 0x65, 0x0D, 0x0A, 0x0D, 0x0A,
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
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        409 => "Conflict",
        _ => "Status",
    }
}

/// Builds a `scim` wire payload from `spec` and `payload_bytes`.
pub fn build_scim_payload(
    _ctx: &WireContext<'_>,
    spec: &ScimSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == ScimSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let method = spec.method.map(dec).unwrap_or_else(|| String::from("GET"));
    let resource = spec
        .resource
        .map(dec)
        .unwrap_or_else(|| String::from("Users"));
    let scimid = spec.scimid.map(dec).unwrap_or_default();
    let resfilter = spec.resfilter.map(dec).unwrap_or_default();
    let hosthdr = spec
        .hosthdr
        .map(dec)
        .unwrap_or_else(|| String::from("idp.example.test"));
    let body = spec.body.map(dec).unwrap_or_default();

    let mut http = String::with_capacity(128 + body.len());
    if let Some(status) = spec.status
        && status != 0
    {
        let _ = write!(
            http,
            "HTTP/1.1 {status} {}\r\nContent-Type: application/scim+json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            reason_phrase(status),
            body.len()
        );
    } else {
        let mut uri = alloc::format!("/scim/v2/{resource}");
        if !scimid.is_empty() {
            let _ = write!(uri, "/{scimid}");
        }
        if !resfilter.is_empty() {
            let _ = write!(uri, "?filter={resfilter}");
        }
        let _ = write!(
            http,
            "{method} {uri} HTTP/1.1\r\nHost: {hosthdr}\r\nAccept: application/scim+json\r\n"
        );
        if !body.is_empty() {
            let _ = write!(
                http,
                "Content-Type: application/scim+json\r\nContent-Length: {}\r\n",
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
